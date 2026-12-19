<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky-Dokumentation

Diese Dokumentation beschreibt die geplante Architektur, die Sicherheitsannahmen und die Roadmap von Safeky. Sie ist Teil der Planungsphase (M0) und wird vor der Implementierung durch Reviews und Spikes geschärft.

## Dokumente

| Dokument | Zweck | Status |
|---|---|---|
| [`ROADMAP.md`](ROADMAP.md) | Meilensteine M0–M7, Exit-Kriterien, Definition of Done, offene Entscheidungen | Entwurf, laufend |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Systemarchitektur, Komponenten, Datenmodell, Plattformgrenzen | Entwurf |
| [`crypto-spec.md`](crypto-spec.md) | Krypto-Suite, Schlüsselhierarchie, Envelopes, Key Lifecycle | Suite `SAFEKY-V1` v0.2, intern eingefroren (ADR-0008); externes Audit bewusst nicht beauftragt |
| [`sync-protocol.md`](sync-protocol.md) | Paarung, Merge-Modell, Sync-Sitzung, Widerruf | Protokoll v1, intern eingefroren (ADR-0008); externes Audit bewusst nicht beauftragt |
| [`threat-model.md`](threat-model.md) | Assets, Angreifer, Trust Boundaries, Risiken | Entwurf v0.1, interne Prüfung erfolgt; externes Audit bewusst nicht beauftragt |
| [`vault-format.md`](vault-format.md) | Kanonisches CBOR-Profil, Item-/Ordner-Payloads, Container, Grenzwerte, Golden Vectors | v1, intern eingefroren (ADR-0008) |
| [`import-export.md`](import-export.md) | Unterstützte Import-/Exportformate, Mapping, Sicherheitsregeln, offene Formate | Entwurf v0.1 |
| [`backup-drill.md`](backup-drill.md) | Automatisierter und manueller Backup-/Restore-Drill | Entwurf (M2) |
| [`reviews/2026-12-19-internal-security-review.md`](reviews/2026-12-19-internal-security-review.md) | Interner Review zu Krypto, Protokoll, Vault und Desktop (kein unabhängiges Audit) | F-01–F-16 behoben, F-17 Info akzeptiert; externes Audit bewusst nicht beauftragt |
| [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md) | Interne kryptografische und Parser-Tiefenprüfung (Hybrid-Kombiner, ACVP-KATs, Parser-Härtung) | abgeschlossen; Restrisiken dokumentiert und akzeptiert |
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
- **M1-Crypto (Suite `SAFEKY-V1`, intern eingefroren):** [`crates/safeky-crypto`](../crates/safeky-crypto/src/lib.rs) – AEAD, Argon2id/HKDF, Hybrid-KEM (X25519 + ML-KEM-768) und Hybrid-Signatur (Ed25519 + ML-DSA-65) gemäß [`crypto-spec.md`](crypto-spec.md), inkl. externer KATs (NIST ACVP FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512, Hybrid-Kombiner-Referenzwerte); Benchmark unter [`spikes/crypto-benchmark.md`](../spikes/crypto-benchmark.md). Kein Produktionscode; interne Tiefenprüfung erfolgt, externes Audit bewusst nicht beauftragt (Restrisiko dokumentiert).
- **M1-Modell & CBOR:** [`crates/safeky-model`](../crates/safeky-model/src/lib.rs) – strikt kanonisches CBOR (RFC 8949 Kernprofil) und Item-/Ordner-Payloads v1 mit Golden Vectors und deterministischen Parser-Mutationstests; Spezifikation in [`vault-format.md`](vault-format.md).
- **M1-Vault & CLI (Entwurf):** [`crates/safeky-vault`](../crates/safeky-vault/src/lib.rs) – lokaler Single-File-Container mit RootKey/VaultKey/Item-/AttachmentKeys, Recovery-Code, verschlüsselten Item- und Attachment-Records, Ordnern, Golden Vectors für Container/Records/AADs, `sync_keys`/`rotate_keys`/`from_paired`/`replace_items`/`replace_folders`/Attachment-API; [`crates/safeky-otp`](../crates/safeky-otp/src/lib.rs) – RFC-6238-TOTP/RFC-4226-HOTP-Generierung (6 Tests); [`crates/safeky-cli`](../crates/safeky-cli/src/main.rs) – interaktives Entwicklungs-CLI `safeky` für lokale Operationen inkl. `totp` und Sync-Referenzbefehlen. Kein Produktionscode.
- **M2 Import/Export (Fortschritt):** [`crates/safeky-import`](../crates/safeky-import/src/lib.rs) (Bitwarden JSON unverschlüsselt/passwortgeschützt, flexibles CSV, KeePass KDBX inkl. Hierarchie/Historie/Anhängen, 1Password 1PUX inkl. Datei-Anhängen, Parser-Robustheitstests) und [`crates/safeky-export`](../crates/safeky-export/src/lib.rs) (Bitwarden JSON, CSV); CLI-Befehle `import` und `export`. Details und offene Formate in [`import-export.md`](import-export.md).
- **M3 Sync-Kern:** [`crates/safeky-p2p`](../crates/safeky-p2p/src/lib.rs) – Geräteidentität (hybrides Signatur-/KEM-Schlüsselpaar), signierte Pairing-Angebote mit Ablaufzeit/Relay-Hinweisen, SAS, hybrid verschlüsseltes und signiertes Pairing-Bundle (RootKey/VaultKey/Epoche/Geräteliste), signierte monotone Geräteliste, Key-Grants mit KEM- und Listenbindung, Widerruf mit Epochenrotation und Rollback, Item-Abbildung auf `safeky-model::Item` inkl. Feld-/Lifecycle-Konflikten, kausale Ordner-Dokumente, signierte/verschlüsselte Attachment-Blobs, Tombstone-Bereinigung, signierte/verschlüsselte Sync-Bundles, 3-Geräte-Offline-Sync und verschlüsselte SQLite-Persistenz (Root-Key-Verifier; RootKey/VaultKey werden nie gespeichert). 19 Tests (inkl. Golden Vektor für ItemDoc und Mutationsrobustheit). Details: [ADR-0006](adr/0006-pairing-device-list-revocation.md), [`sync-protocol.md`](sync-protocol.md).
- **M3 Transport & Pairing:** [`crates/safeky-p2p-iroh`](../crates/safeky-p2p-iroh/src/lib.rs) – `iroh`-Adapter mit `presets::Minimal`, deaktiviertem oder explizit konfiguriertem Custom-Relay, mDNS-Lookup (Dienst `safeky-sync`), kein `N0`-Preset; Sync über ALPN `safeky-sync/1` (Gerätelisten-Update, Stale-Epoch-Grant/Snapshot), Pairing über ALPN `safeky-pair/1` (Invite-Text/QR, SAS-Bestätigung beidseitig, einmaliges Bundle), Relay-only-Test mit lokalem `iroh-relay` ohne Klartext im Bundle, Discovery-Test per MemoryLookup, Parser-Robustheitstests für Transport-Frames und Pairing-Invites. 8 Tests. Details: [ADR-0007](adr/0007-relay-discovery-strategy.md).
- **M4 Browser-Extensions (umgesetzt):** [`crates/safeky-wasm`](../crates/safeky-wasm/src/lib.rs) – wasm32-Bindings um `safeky-vault` (Vault erstellen/entsperren/sperren, strikte HTTP(S)-Origin-Prüfung, Login-Speichern mit Passwort-Historie, TOTP, verschlüsselter `.safeky`-Export/-Import, Passkey-Verwaltung, WebAuthn-ES256-Erstellung/-Assertion mit RP-/Origin-/Allow-List-Prüfung); [`apps/extension`](../apps/extension/README.md) – Manifest-V3-Basis für Chrome/Firefox mit lokalem WASM-Vault, Popup/Options-UI, On-Demand-Autofill, Formular-Submit-Erfassung, Suche, TOTP, Passkey-Verwaltung, opt-in Chrome-Passkey-Provider-Beta (`webAuthenticationProxy`), Desktop-Brücke, vier Farbschemata und verschlüsseltem Backup/Restore; Node-Unit-, WASM-Smoke- und Browser-E2E-Tests (Chromium/Edge inkl. Passkey-Create/Get und Backup-Restore), Kontrast-/Barrierefreiheitsprüfung, Store-Checkliste/Datenschutzerklärung. [`crates/safeky-bridge`](../crates/safeky-bridge/src/lib.rs) + Desktop-Broker – authentifizierte Native-Messaging-Brücke (Status/Sync-Anstoß/Lock, Named Pipe/Unix-Socket). Details/Grenzen im Extension-README.
- **M2/M3 Desktop-App & Tray (Alpha):** [`apps/desktop`](../apps/desktop/README.md) – Tauri-2-Desktop-App mit Onboarding (Vault erstellen oder per QR-/SAS-Einladung paaren), Entsperren/Sperren, Login-/Notiz-/Karten-/Identitäts-CRUD mit Suche, TOTP-Editor/Code-Anzeige, Passwort-Generator, Passwort-Historie, Passkey-GUI, Anhangs-GUI (16 MiB pro Datei, 64 MiB gesamt), Ordnerverwaltung mit Hierarchie und Ordner-Sync; Backup/Restore/Merge für `.safeky`-Dateien inkl. Anhängen (Drill in [`backup-drill.md`](backup-drill.md)); Import aus Bitwarden JSON (unverschlüsselt/passwortgeschützt), CSV, 1Password 1PUX und KeePass KDBX inkl. Hierarchie/Anhängen; Klartext-Export nur nach erneuter Passphrase-Bestätigung; Geräteliste mit Widerruf/Rotation, Peer-Verwaltung, manuellem und automatischem Hintergrund-Sync, Konflikt-UI, Epochenübernahme mit Recovery-Code, Auto-Lock, Clipboard-Auto-Clear (best effort), Farbschemata Hell/Dunkel/System/Hoher Kontrast und Tray-Agent. Langlebiger iroh-Endpunkt mit stabilem Transport-Schlüssel, gelernte Peer-Adresshinweise; 6 Backend-Tests inkl. Backup-Restore-Drill und Drei-Geräte-Sync mit Ordnern/Passkeys/Anhängen. Details und Grenzen in [`apps/desktop/README.md`](../apps/desktop/README.md).
- **Desktop-Builds (Windows/macOS/Linux):** [`apps/desktop/BUILDING.md`](../apps/desktop/BUILDING.md) und [`.github/workflows/desktop-build.yml`](../.github/workflows/desktop-build.yml) – plattformspezifische Tauri-Configs, Linux-Systempakete, Universal-macOS-Build, Build-Skripte, Unix-Dateiberechtigungen, statische Barrierefreiheits- und CI für Linux/macOS/Windows.
- **M5-Vorarbeit (Android-FFI, begonnen):** [`crates/safeky-ffi`](../crates/safeky-ffi/README.md) – UniFFI-0.33-Bindings des Rust-Cores für Kotlin: Vault-Lebenszyklus/CRUD/Ordner/Anhänge/Backup/Recovery, Importvorschau + Anwenden (Bitwarden JSON/CSV/KDBX/1PUX), Klartext-Export mit Bestätigungsflag, TOTP/HOTP und Sync-Kern (verschlüsselte SQLite-Persistenz, kausale Dokumente/Tombstones, signierte/verschlüsselte Bundles, Pairing-Helfer). `uniffi-bindgen`-Binary erzeugt Kotlin-Bindings (JNA); 4 Integrationstests.
- **M5 Android-App (Alpha, begonnen):** [`apps/android`](../apps/android/README.md) – Kotlin/Jetpack-Compose-App (minSdk 26, keine INTERNET-Berechtigung) mit Onboarding/Unlock/Recovery, Vault-Liste/Suche/Ordnerfilter, Login-/Notiz-Editor inkl. TOTP, Detailansicht/Kopieren/Passwort-Historie, verschlüsseltem Backup/Restore und Importen via SAF, Klartext-Export nach Re-Auth, optionaler Biometrie-/Keystore-Entsperrung, Hintergrund-Auto-Lock, vier Farbschemata, lokalem Web-AutofillService und manuellem Sync-Bundle-Austausch; Native-Build- und Bindings-Skripte; Debug-APK inkl. nativer Libs für arm64-v8a/armeabi-v7a/x86_64 und Lint erfolgreich gebaut. Offen: iroh-Transport über FFI, CredentialProviderService/Passkeys, Anhangs-/Karten-/Identitäts-UI, Ordner-Umbenennen/-Löschen, Geräte-Smoke-Tests.
- **Offen (M4-extern/M3-Rest/M1-Rest/M2-Rest/M5+):** M4-extern (Store-Konten/Einreichung/Review, Installer-Integration des Native Hosts, Firefox-Real-Browser-Smoke-Test, Vault-/Passkey-Delegation an Desktop, UV-Flag/Attestierung der Passkey-Beta); M5-Ausbau (Credential Manager/Passkeys, iroh-Transport über FFI, High-Level-Revokation/Epochenrotation, Anhangs-/Karten-/Identitäts-UI, Ordnerverwaltung, Tests); echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests; Delta-/Chunking-Optimierung (nur mit neuer Protokollversion); Live-Neubindung des Endpunkts bei Relay-Änderungen; macOS-/Linux-Smoke-Tests und Code-Signing/Notarisierung; formales Barrierefreiheits-Audit; Coverage-guided Fuzzing der Parser; WASM-Kalibrierung/Benchmark. Kein externes Audit (bewusst nicht beauftragt; interne Prüfung und Restrisiko in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md)).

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
