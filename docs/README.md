<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky-Dokumentation

Diese Dokumentation beschreibt die geplante Architektur, die Sicherheitsannahmen und die Roadmap von Safeky. Sie ist Teil der Planungsphase (M0) und wird vor der Implementierung durch Reviews und Spikes geschärft.

## Dokumente

| Dokument | Zweck | Status |
|---|---|---|
| [`ROADMAP.md`](ROADMAP.md) | Meilensteine M0–M7, Exit-Kriterien, Definition of Done, offene Entscheidungen | Entwurf, laufend |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Systemarchitektur, Komponenten, Datenmodell, Plattformgrenzen | Entwurf |
| [`crypto-spec.md`](crypto-spec.md) | Krypto-Suite, Schlüsselhierarchie, Envelopes, Key Lifecycle | Entwurf v0.1, Review ausstehend |
| [`sync-protocol.md`](sync-protocol.md) | Paarung, Merge-Modell, Sync-Sitzung, Widerruf | Entwurf v0.1, Review ausstehend |
| [`threat-model.md`](threat-model.md) | Assets, Angreifer, Trust Boundaries, Risiken | Entwurf v0.1, Review ausstehend |
| [`vault-format.md`](vault-format.md) | Kanonisches CBOR-Profil, Item-/Ordner-Payloads, Container, Grenzwerte, Golden Vector | Entwurf v0.1 |
| [`import-export.md`](import-export.md) | Unterstützte Import-/Exportformate, Mapping, Sicherheitsregeln, offene Formate | Entwurf v0.1 |
| [`adr/README.md`](adr/README.md) | Architecture Decision Records und Index | laufend |
| [`../README.md`](../README.md) | Projektüberblick und Einstieg | Entwurf |
| [`../CONTRIBUTING.md`](../CONTRIBUTING.md) | Beiträge, DCO, ADR-Prozess | Entwurf |
| [`../SECURITY.md`](../SECURITY.md) | Sicherheitsmeldungen | Entwurf |

## Konventionen

- **Sprache:** Deutsch; Code, Bezeichner und Commit-Präfixe dürfen englisch sein. Eine englische Fassung ist vor dem ersten öffentlichen Release geplant.
- **Status:** Jedes Dokument trägt einen Status. `Entwurf` bedeutet, dass Inhalte noch nicht eingefroren sind. `Accepted` bei ADRs bedeutet, dass die Entscheidung gilt, bis sie durch ein neues ADR abgelöst wird.
- **Schlüsselwörter:** In Spezifikationen werden `MUSS`, `SOLL`, `KANN` im Sinne von RFC 2119/8174 verwendet.
- **Sicherheitsaussagen:** Klar unterscheiden zwischen „verhindert“, „erkennt“ und „erschwert“. Keine absoluten Sicherheitsversprechen.
- **Lizenz:** Alle Dokumente stehen – sofern nicht anders gekennzeichnet – unter GPL-3.0-or-later. SPDX-Kennung am Dateianfang.
- **Querverweise:** Relative Links verwenden, damit die Dokumente im Repository und in Forks funktionieren.

## Umsetzungsstand

- **M0-Spikes:** [`spikes/README.md`](../spikes/README.md) – Statusübersicht der durchgeführten und offenen Spikes.
- **M1-Vorarbeit:** [`crates/safeky-sync`](../crates/safeky-sync/src/lib.rs) – Referenzimplementierung der kausalen Multi-Value-Register aus [`sync-protocol.md`](sync-protocol.md) mit Unit- und Property-Tests (`cargo test -p safeky-sync`).
- **M1-Crypto (Entwurf):** [`crates/safeky-crypto`](../crates/safeky-crypto/src/lib.rs) – AEAD, Argon2id/HKDF, Hybrid-KEM (X25519 + ML-KEM-768) und Hybrid-Signatur (Ed25519 + ML-DSA-65) gemäß [`crypto-spec.md`](crypto-spec.md); Benchmark unter [`spikes/crypto-benchmark.md`](../spikes/crypto-benchmark.md). Kein Produktionscode, Audit ausstehend.
- **M1-Modell & CBOR:** [`crates/safeky-model`](../crates/safeky-model/src/lib.rs) – strikt kanonisches CBOR (RFC 8949 Kernprofil) und Item-/Ordner-Payloads v1 mit Golden Vector; Spezifikation in [`vault-format.md`](vault-format.md).
- **M1-Vault & CLI (Entwurf):** [`crates/safeky-vault`](../crates/safeky-vault/src/lib.rs) – lokaler Single-File-Container mit RootKey/VaultKey/ItemKeys, Recovery-Code, verschlüsselten Item-Records, Ordnern, `sync_keys`/`rotate_keys`/`from_paired`/`replace_items` (7 Unit- + 7 Integrationstests); [`crates/safeky-otp`](../crates/safeky-otp/src/lib.rs) – RFC-6238-TOTP/RFC-4226-HOTP-Generierung (6 Tests); [`crates/safeky-cli`](../crates/safeky-cli/src/main.rs) – interaktives Entwicklungs-CLI `safeky` für lokale Operationen inkl. `totp` und Sync-Referenzbefehlen (`sync-init`, `sync-invite`, `sync-join`, `sync-now`, `devices`, `revoke`). Kein Produktionscode.
- **M2 Import/Export (Beginn):** [`crates/safeky-import`](../crates/safeky-import/src/lib.rs) (Bitwarden JSON, flexibles CSV für Chrome/Edge, LastPass, 1Password CSV, generisch, KeePass KDBX mit Passwort/Keyfile, 1Password 1PUX) und [`crates/safeky-export`](../crates/safeky-export/src/lib.rs) (Bitwarden JSON, CSV); CLI-Befehle `import` und `export`. Details und offene Formate in [`import-export.md`](import-export.md).
- **M3 Sync-Kern:** [`crates/safeky-p2p`](../crates/safeky-p2p/src/lib.rs) – Geräteidentität (hybrides Signatur-/KEM-Schlüsselpaar), signierte Pairing-Angebote mit Ablaufzeit/Relay-Hinweisen, SAS, hybrid verschlüsseltes und signiertes Pairing-Bundle (RootKey/VaultKey/Epoche/Geräteliste), signierte monotone Geräteliste, Key-Grants mit KEM- und Listenbindung, Widerruf mit Epochenrotation und Rollback, Item-Abbildung auf `safeky-model::Item` inkl. Feld-/Lifecycle-Konflikten, Tombstone-Bereinigung, signierte/verschlüsselte Sync-Bundles, 3-Geräte-Offline-Sync und verschlüsselte SQLite-Persistenz (Root-Key-Verifier; RootKey/VaultKey werden nie gespeichert). 15 Tests. Details: [ADR-0006](adr/0006-pairing-device-list-revocation.md), [`sync-protocol.md`](sync-protocol.md).
- **M3 Transport & Pairing:** [`crates/safeky-p2p-iroh`](../crates/safeky-p2p-iroh/src/lib.rs) – `iroh`-Adapter mit `presets::Minimal`, deaktiviertem oder explizit konfiguriertem Custom-Relay, mDNS-Lookup (Dienst `safeky-sync`), kein `N0`-Preset; Sync über ALPN `safeky-sync/1` (Gerätelisten-Update, Stale-Epoch-Grant/Snapshot), Pairing über ALPN `safeky-pair/1` (Invite-Text/QR, SAS-Bestätigung beidseitig, einmaliges Bundle), Relay-only-Test mit lokalem `iroh-relay` ohne Klartext im Bundle, Discovery-Test per MemoryLookup. 6 Tests. Details: [ADR-0007](adr/0007-relay-discovery-strategy.md).
- **M2/M3 Desktop-App & Tray (Alpha):** [`apps/desktop`](../apps/desktop/README.md) – Tauri-2-Desktop-App mit Onboarding (Vault erstellen oder per QR-/SAS-Einladung paaren), Entsperren/Sperren, Login-/Notiz-CRUD mit Suche, TOTP-Editor/Code-Anzeige, Passwort-Generator, Passwort-Historie und Ordnern; Backup/Restore/Merge für `.safeky`-Dateien; Import aus Bitwarden JSON/CSV, 1Password 1PUX und KeePass KDBX mit Vorschau und eigenem Import-Ordner; Klartext-Export nur nach erneuter Passphrase-Bestätigung; Geräteliste mit Widerruf/Rotation, Peer-Verwaltung, manuellem und automatischem Hintergrund-Sync, Konflikt-UI (Feldwerte, Lösch-/Bearbeiten-Konflikte), Epochenübernahme mit Recovery-Code, Auto-Lock, Clipboard-Auto-Clear (best effort), Farbschemata Hell/Dunkel/System/Hoher Kontrast und Tray-Agent (Fenster anzeigen, Jetzt synchronisieren, Sperren, Beenden; Schließen blendet in den Tray aus). Langlebiger iroh-Endpunkt mit stabilem Transport-Schlüssel, gelernte Peer-Adresshinweise; 4 Backend-Tests (Adresshinweise/QR/Hex; CRUD inkl. TOTP/Generator/Ordner/Historie, Lock/Unlock, Settings/Auto-Lock, Peers; Backup/Restore/Merge und Import/Export; Drei-Geräte-Pairing, bidirektionaler Sync und Widerruf mit Epochenrotation). Details und Grenzen in [`apps/desktop/README.md`](../apps/desktop/README.md).
- **Desktop-Builds (Windows/macOS/Linux):** [`apps/desktop/BUILDING.md`](../apps/desktop/BUILDING.md) und [`.github/workflows/desktop-build.yml`](../.github/workflows/desktop-build.yml) – plattformspezifische Tauri-Configs, Linux-Systempakete, Universal-macOS-Build, Build-Skripte, Unix-Dateiberechtigungen und CI für Linux/macOS/Windows.
- **Offen (M3-Rest/M2-Rest):** echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests; Commitment-Reveal vor SAS-Anzeige; Delta-/Chunking-Optimierung; externe Protokoll-/Krypto-Prüfung; Live-Neubindung des Endpunkts bei Relay-Änderungen; GUI für Anhänge/Passkeys und Karten-/Identitäts-Editor; Ordner-Sync/Hierarchie; macOS-/Linux-Smoke-Tests und Code-Signing/Notarisierung; Barrierefreiheits-Audit.

## Noch geplante Detaildokumente

Diese Dokumente sind M0-Arbeitsergebnisse und werden nach den Spikes und Reviews angelegt:

| Dokument | Inhalt | Meilenstein |
|---|---|---|
| `pairing.md` | Detailliertes Paarungsprotokoll inklusive QR-/Datei-Formaten | M3 |
| `backup-spec.md` | Backup-Passphrase, Rotation/Erinnerungen, Integritätsprüfung, Restore- und Merge-Ablauf | M2 |
| `design-system.md` | Design-Tokens, Farbschemata, Kontrast- und Barrierefreiheitsregeln | M2 |
| `test-strategy.md` | Testpyramide, Fuzzing, Chaos-Tests, Plattformmatrix | M1 |
| `release-process.md` | Signierung, reproduzierbare Builds, Store-Veröffentlichung | M7 |

## Dokumentations-Workflow

1. Änderungen an sicherheitskritischen Dokumenten werden im Pull Request begründet.
2. Größere Entscheidungen werden als ADR festgehalten und in [`adr/README.md`](adr/README.md) indexiert.
3. Nach Abschluss eines Meilensteins wird der Status der Dokumente aktualisiert; veraltete Entwürfe werden nicht stillschweigend stehen gelassen.
4. Die Roadmap bleibt die zentrale Übersicht über Reihenfolge und Exit-Kriterien.
