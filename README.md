<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky

Safeky ist ein geplanter quelloffener Passwort-Manager für Windows, macOS, Linux, Android sowie Chrome und Firefox.

Im Mittelpunkt stehen:

- **Local-first:** Jede App funktioniert vollständig offline.
- **Peer-to-Peer:** Geräte synchronisieren sich direkt, ohne zentralen Safeky-Server und ohne Benutzerkonto.
- **Zero Knowledge:** Klartext und Schlüssel verlassen das Gerät nie.
- **Post-Quantum-hybrid:** Hybride Verfahren aus klassischer und quantensicherer Kryptografie.
- **Mehr als Passwörter:** Passkeys, TOTP-Tokens, sichere Notizen, Karten, Identitäten und Anhänge.
- **Datenhoheit:** Import aus verbreiteten Passwort-Managern und verschlüsselter Export.

> **Status: Frühe Umsetzungsphase (M0–M3-Kern, Dezember 2026).** Dieses Repository enthält Dokumentation, Architekturentscheidungen, Roadmap, M0-Spikes, Rust-Core-Crates für Vault, Krypto, Import/Export und P2P-Sync, eine Entwicklungs-CLI mit Sync-Referenzfluss sowie eine erste Tauri-2-Desktop-App (Alpha) mit Vault-UI, Pairing/Sync-UI und Tray-Agent unter [`apps/desktop`](apps/desktop/README.md). Die M4-Browser-Extensions für Chrome und Firefox (lokaler WASM-Vault, Autofill, Formular-Erfassung, TOTP, Passkey-Verwaltung, opt-in Chrome-Passkey-Provider-Beta, verschlüsseltes Backup, vier Farbschemata, Native-Messaging-Brücke zur Desktop-App) liegen unter [`apps/extension`](apps/extension/README.md) und [`crates/safeky-wasm`](crates/safeky-wasm/src/lib.rs); Store-Einreichung und Mobile-Apps stehen noch aus. Die Vault-/Krypto-/Sync-Formate v1 sind intern eingefroren (ADR-0008). Für M6 stehen der gemeinsame Passkey-Kern (`crates/safeky-passkey`), der erweiterte lokale Broker, der Windows-COM-Provider samt Dev-Signatur-/Smoke-Test-Skripten, lokaler WebAuthn-Testseite und MSIX-Buildskript sowie die macOS-Credential-Provider-Extension mit XcodeGen-Build/Ad-hoc-Einbettung in CI bereit (ADR-0009); die interaktive Windows-Hello-/Browser-Testmatrix, Signierung/Notarisierung und ein MSIX-Produktionszertifikat stehen noch aus. Ein externes Audit wurde bewusst nicht beauftragt (interne/KI-gestützte Prüfung, Restrisiko dokumentiert in [`docs/reviews/2026-12-19-internal-deep-review.md`](docs/reviews/2026-12-19-internal-deep-review.md)).

## Ziele für v1.0

- Persönlicher Vault für einen Eigentümer mit mehreren Geräten.
- Native Desktop-Apps für Windows, macOS und Linux auf Basis von Rust und Tauri 2.
- Android-App mit Autofill und Credential-Manager-Integration.
- Browser-Extensions für Chrome und Firefox mit Autofill, TOTP und – soweit die Plattform es erlaubt – Passkeys.
- Direkte P2P-Synchronisation zwischen Desktop- und Android-Geräten; Browser-Extensions nutzen die Desktop-App als Broker.
- Verschlüsselte `.safeky`-Backups sowie Import und Export gängiger Formate.
- Open Source unter der GPL-3.0-or-later, mit interner/KI-gestützter Sicherheitsprüfung als Release-Gate (kein externes Audit; Restrisiko dokumentiert und akzeptiert).

## Nicht-Ziele für v1.0

- Kein Safeky-Benutzerkonto, kein Sync-Server und kein SaaS-Angebot.
- Kein Teilen, keine Familien- oder Team-Vaults, keine Rollen oder Enterprise-Funktionen.
- Keine iOS-App in v1.0.
- Kein asynchroner „Briefkasten“ für Sync, solange Geräte nicht gleichzeitig erreichbar sind.
- Keine Passkey-Provider-Unterstützung in Firefox für beliebige Websites, solange Mozilla keine entsprechende API anbietet.

## Aktueller Umsetzungsstand

- **M0-Spikes:** Transportwahl `iroh` (ADR-0005), Tauri-Tray-App baut und startet unter Windows, Chrome-Passkey-Skelett; Details in [`spikes/README.md`](spikes/README.md).
- **M1-Core (Beginn):**
  - [`crates/safeky-sync`](crates/safeky-sync/src/lib.rs) – kausale Multi-Value-Register mit 11 Tests.
  - [`crates/safeky-crypto`](crates/safeky-crypto/src/lib.rs) – Entwurf von AEAD, Argon2id/HKDF, Hybrid-KEM (X25519 + ML-KEM-768) und Hybrid-Signatur (Ed25519 + ML-DSA-65) mit 40 Tests inkl. externer KATs (NIST ACVP FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512, Hybrid-Kombiner); Benchmark in [`spikes/crypto-benchmark.md`](spikes/crypto-benchmark.md). **Kein Produktionscode; interne Tiefenprüfung erfolgt, externes Audit bewusst nicht beauftragt (Restrisiko dokumentiert).**
  - [`crates/safeky-model`](crates/safeky-model/src/lib.rs) – kanonisches CBOR-Profil (RFC 8949) und Item-/Ordner-Payloads v1 mit Golden Vector; Spezifikation in [`docs/vault-format.md`](docs/vault-format.md).
  - [`crates/safeky-vault`](crates/safeky-vault/src/lib.rs) – lokaler verschlüsselter Single-File-Container: Passphrase-/Recovery-Wrap des RootKeys, VaultKey, ItemKeys, verschlüsselte Item-Records, Ordner-Metadaten sowie `sync_keys`/`rotate_keys`/`from_paired`/`replace_items` für den Sync; 7 Unit- + 7 Integrationstests. Formatbeschreibung in [`docs/vault-format.md`](docs/vault-format.md).
  - [`crates/safeky-otp`](crates/safeky-otp/src/lib.rs) – RFC-6238/4226-TOTP/HOTP-Berechnung (SHA1/SHA256/SHA512) mit offiziellen Testvektoren.
  - [`crates/safeky-p2p`](crates/safeky-p2p/src/lib.rs) – Sync-Kern (Entwurf): Geräteidentität, signierte Pairing-Angebote mit Ablaufzeit/Relay-Hinweisen, 8-stelliger SAS, hybrid verschlüsseltes/signiertes Pairing-Bundle (RootKey/VaultKey/Epoche/Geräteliste), signierte monotone Geräteliste, Key-Grants mit KEM-/Listenbindung, Widerruf mit Epochenrotation und Rollback, Item-Abbildung auf `safeky-model::Item` mit Feld-/Lifecycle-Konflikten, Tombstone-Bereinigung, signierte/verschlüsselte Sync-Bundles, 3-Geräte-Offline-Sync und verschlüsselte SQLite-Persistenz (`save_sqlite`/`load_sqlite`, Root-Key-Verifier; RootKey/VaultKey werden nie gespeichert). 19 Tests. Details: [ADR-0006](docs/adr/0006-pairing-device-list-revocation.md), [`docs/sync-protocol.md`](docs/sync-protocol.md).
  - [`crates/safeky-p2p-iroh`](crates/safeky-p2p-iroh/src/lib.rs) – `iroh`-Transportadapter (Entwurf): `presets::Minimal` ohne `N0`-Preset, deaktiviertes Relay im LAN/Direktmodus oder explizit konfigurierte Custom-Relays, mDNS-Lookup (`safeky-sync`, `iroh-mdns-address-lookup`), Sync über ALPN `safeky-sync/1` inkl. Gerätelisten-Update und Stale-Epoch-Key-Grant/Snapshot, Pairing über ALPN `safeky-pair/1` (Invite-Text/QR, SAS-Bestätigung beidseitig, einmaliges Bundle), Relay-only-Test mit lokalem `iroh-relay`, Discovery-Test per MemoryLookup, dazu Parser-Robustheitstests für Transport-Frames und Pairing-Invites. 8 Tests. Details: [ADR-0007](docs/adr/0007-relay-discovery-strategy.md).
  - [`crates/safeky-cli`](crates/safeky-cli/src/main.rs) – Entwicklungs-CLI (`safeky`) für `init`, `add-login`, `add-note`, `list`, `show`, `totp`, `delete`, `import`, `export`, `reset-passphrase` sowie Sync-Referenzbefehle `sync-init`, `sync-invite`, `sync-join`, `sync-now`, `devices`, `revoke`.
  - [`crates/safeky-import`](crates/safeky-import/src/lib.rs) und [`crates/safeky-export`](crates/safeky-export/src/lib.rs) – Import aus Bitwarden JSON (unverschlüsselt), flexibler CSV (Chrome/Edge, LastPass, 1Password CSV, generisch), KeePass KDBX (Passwort/Keyfile) und 1Password 1PUX; Export nach Bitwarden JSON/CSV; Details in [`docs/import-export.md`](docs/import-export.md).
- **Desktop-App & Tray (Alpha):** [`apps/desktop`](apps/desktop/README.md) – Tauri-2-App mit Onboarding (Vault erstellen oder per QR-/SAS-Einladung paaren), Entsperren/Sperren, Item-CRUD für Logins/Notizen inkl. TOTP-Editor, Passwort-Generator, Passwort-Historie und Ordnern; Backup/Restore/Merge für `.safeky`-Dateien; Import aus Bitwarden JSON/CSV, 1Password 1PUX und KeePass KDBX mit Vorschau und eigenem Import-Ordner; Klartext-Export nur nach erneuter Passphrase-Bestätigung; Geräteliste mit Widerruf/Rotation, Peer-Verwaltung, manuellem und automatischem Hintergrund-Sync, Konfliktlöse-UI, Epochenübernahme, Auto-Lock, Clipboard-Auto-Clear (best effort), Farbschemata Hell/Dunkel/System/Hoher Kontrast und Tray-Agent (Fenster anzeigen, Jetzt synchronisieren, Sperren, Beenden; Schließen blendet in den Tray aus). Statische UI ohne externe Ressourcen, strikte CSP, keine Tauri-Plugins außer `core:default` (native Dateidialoge über `rfd` im Rust-Host). Details und Grenzen in [`apps/desktop/README.md`](apps/desktop/README.md).
- **Desktop-Builds (Windows/macOS/Linux):** [`apps/desktop/BUILDING.md`](apps/desktop/BUILDING.md) beschreibt Systemabhängigkeiten, Bundle-Ausgaben (Windows NSIS, macOS Universal `.app`/`.dmg`, Linux `.deb`/AppImage), Build-Skripte und Signierung; [`.github/workflows/ci.yml`](.github/workflows/ci.yml) baut/testet alle drei Plattformen. Windows lokal geprüft; macOS/Linux-Smoke-Tests und Signierung/Notarisierung stehen noch aus.
- **CI/CD-Pipeline:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) läuft bei Pushes auf `main`, Pull Requests, manuell und bei Tags `v*`; baut/testet den Core-Workspace, CLI + Native Host (Linux/Windows/macOS universal), Desktop-Apps (Linux `.deb`/AppImage, macOS `.dmg`/`.app.zip`, Windows NSIS), Browser-Extensions (Chrome-/Firefox-ZIPs) und Android-APKs (Debug + unsigniertes Release) als GitHub-Actions-Artefakte. Tag-Builds veröffentlichen alle Artefakte automatisch als GitHub Release.
*\; baut/testet den Core-Workspace, CLI + Native Host (Linux/Windows/macOS universal), Desktop-Apps (Linux \.deb\/AppImage, macOS \.dmg\/\.app.zip\, Windows NSIS), Browser-Extensions (Chrome-/Firefox-ZIPs) und Android-APKs (Debug + unsigniertes Release) als GitHub-Actions-Artefakte. Tag-Builds veröffentlichen alle Artefakte automatisch als GitHub Release.
- **Browser-Extensions (M4-Beginn):** [`crates/safeky-wasm`](crates/safeky-wasm/src/lib.rs) und [`apps/extension`](apps/extension/README.md) – Manifest-V3-Basis für Chrome/Firefox mit lokalem WASM-Vault, strikter Origin-Prüfung, On-Demand-Autofill, TOTP, Login-Speichern inkl. Formular-Submit-Erfassung (flüchtiger Kandidat), Passkey-Verwaltung, opt-in Chrome-Passkey-Provider-Beta (`webAuthenticationProxy`, ES256), verschlüsseltem `.safeky`-Backup/Restore und vier Farbschemata; Node-/WASM-Smoke-Tests und Kontrastprüfung. Native-Messaging-Brücke sowie echte Passkey-E2E-/Store-Tests stehen noch aus.
- **M5 Android (Alpha):** [`apps/android`](apps/android/README.md) – Kotlin-/Jetpack-Compose-App (minSdk 26, `INTERNET`/`ACCESS_NETWORK_STATE` nur für optionalen iroh-P2P-Sync) auf Basis von `safeky-ffi`: Onboarding (Vault anlegen/entsperren per Passphrase oder Recovery-Code, Pairing als neues Gerät per Einladungstext + SAS), einmaliger Recovery-Code-Dialog, Vault-Liste mit Suche/Ordnerfilter, Login-/Notiz-Editor inkl. TOTP, Detailansicht mit Kopieren (Clipboard-Auto-Clear 30 s), Passwort-Historie, Löschen; verschlüsseltes Backup/Restore und Importe (Bitwarden JSON/CSV/KDBX/1PUX) über SAF, Klartext-Export nur nach erneuter Passphrase; optionaler biometrischer Komfort-Unlock über Android-Keystore (AES-GCM, per-use BIOMETRIC_STRONG); Auto-Lock im Hintergrund; vier Farbschemata; lokaler AutofillService (exakter WebDomain-Hostabgleich, nur bei entsperrtem Vault); P2P-Pairing (Invite/SAS, voller PQ-Invite-Text zu groß für QR -> Textübertragung) und synchronisierbarer Peer-Sync über iroh (QUIC/mDNS, optionale Custom-Relays), manueller Sync-Bundle-Fallback; Native-Libs via cargo-ndk-Skript für arm64-v8a/armeabi-v7a/x86_64, UniFFI-Kotlin-Bindings via Skript. **Offen:** Zwei-Geräte-/Mehrgeräte-Smoke-Tests, High-Level-Revokation/Epochenrotation, Konfliktlöse-UI, QR-Scanner, CredentialProviderService/Passkeys, Anhangs-/Karten-/Identitäts-UI, Ordner-Umbenennen/-Löschen.
- **M6 Native Passkey-Provider (Windows/macOS, umgesetzt 20. Dezember 2026):** [`crates/safeky-passkey`](crates/safeky-passkey/src/lib.rs) (ES256-WebAuthn/CTAP2-Kern), Broker-Methoden `passkey_status`/`passkeys_list`/`passkey_create`/`passkey_get` mit User-Verification-Pflicht, Windows-COM-Provider [`apps/desktop/windows-provider`](apps/desktop/windows-provider/src/main.rs) inkl. Windows-Hello-UV, Signaturprüfung, Metadaten-Sync und MSIX-Skript [`apps/desktop/scripts/build-windows-msix.ps1`](apps/desktop/scripts/build-windows-msix.ps1), macOS-Extension-Quellen unter [`apps/desktop/macos/CredentialProvider`](apps/desktop/macos/CredentialProvider/README.md). Details in [ADR-0009](docs/adr/0009-native-passkey-provider.md); **offen:** echte OS-/Browser-Testmatrix, Signierung/Notarisierung, macOS-Xcode-Einbettung.
- **Offen:** echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests, Delta-/Chunking-Optimierung (neue Protokollversion nötig), M4-Rest (Desktop-Brücke, Passkey-Provider/E2E, Formular-Submit-Erfassung, Store-Review), M5-Ausbau (Gradle-Neubau/Geräte-Smoke-Tests, Credential-Manager/Passkeys, High-Level-Revokation/Epochenrotation, Konfliktlöse-UI, QR-Scanner, weitere UI-Funktionen), M6-Rest (OS-/Browser-Testmatrix, macOS-Xcode-Build, Signierung/Notarisierung), weitere M0-Plattformspikes (Android/macOS/Chrome/Windows-Passkey, MSIX), GUI für Anhänge/Passkeys und Karten-/Identitäts-Editor, Ordner-Sync/Hierarchie, macOS-/Linux-Smoke-Tests und Code-Signing/Notarisierung, Mobile-Apps, Selfhosting-Doku für Relays, Coverage-guided Fuzzing. Kein externes Audit (bewusst nicht beauftragt; interne Prüfung und Restrisiko in [`docs/reviews/2026-12-19-internal-deep-review.md`](docs/reviews/2026-12-19-internal-deep-review.md)).

## Lokaler Vault ausprobieren (M1-Entwurf)

```powershell
cargo run -p safeky-cli -- init demo.safeky --name "Demo"
cargo run -p safeky-cli -- add-login demo.safeky --title "Example" --username alice --url https://example.com
cargo run -p safeky-cli -- add-note demo.safeky --title "Notiz" --notes "Hallo"
cargo run -p safeky-cli -- list demo.safeky
cargo run -p safeky-cli -- show demo.safeky <item-id>
cargo run -p safeky-cli -- totp demo.safeky <item-id>
cargo run -p safeky-cli -- import demo.safeky bitwarden-export.json --format bitwarden-json
cargo run -p safeky-cli -- import demo.safeky export.1pux --format 1pux
cargo run -p safeky-cli -- import demo.safeky database.kdbx --format kdbx
cargo run -p safeky-cli -- export demo.safeky export.json --format bitwarden-json
cargo run -p safeky-cli -- reset-passphrase demo.safeky
```

Passphrasen und Login-Passwörter werden verdeckt abgefragt. `init` zeigt den Recovery-Code einmalig an. Die CLI ist ein Entwicklungswerkzeug, keine fertige Endnutzer-Oberfläche; sie schreibt den Container bei jeder Änderung vollständig neu verschlüsselt.

### Sync ausprobieren (M3-Entwurf, experimentell)

```powershell
# Gerät A: Vault anlegen und Sync-Store initialisieren
cargo run -p safeky-cli -- init a.safeky --name "Mein Vault"
cargo run -p safeky-cli -- add-note a.safeky --title "Notiz" --notes "Hallo"
cargo run -p safeky-cli -- sync-init a.safeky a.sync.db --device-name "Laptop"
# Gerät A: Einladung erzeugen, Datei zu Gerät B bringen (QR-/Textformat)
cargo run -p safeky-cli -- sync-invite a.safeky a.sync.db invite.txt
# Gerät B: neues Gerät paaren (fragt neue lokale Passphrase; SAS auf beiden Seiten vergleichen)
cargo run -p safeky-cli -- sync-join b.safeky b.sync.db invite.txt --name "Mein Vault" --device-name "Handy"
# Später: manueller Sync (Peer-Endpoint-ID; Relay optional per --relay https://relay.example)
cargo run -p safeky-cli -- sync-now b.safeky b.sync.db --peer <endpoint-id> --addr 192.168.1.10:4444
cargo run -p safeky-cli -- devices a.safeky a.sync.db
cargo run -p safeky-cli -- revoke a.safeky a.sync.db <device-id>
```

Hinweise zum Entwurf: `sync-invite`/`sync-join` sind interaktiv und müssen parallel laufen; Relay-Hinweise werden in die Einladung aufgenommen. Ohne `--relay` bleibt der Transport auf LAN/Direktverbindungen oder mDNS beschränkt. Der CLI-Sync-Fluss ist eine Referenzimplementierung; die Endnutzer-UI folgt mit der Desktop-App.

## Technische Eckpunkte

| Bereich | Entscheidung |
|---|---|
| Sprache des Cores | Rust, gemeinsame Crates für Krypto, Vault, Sync, Import/Export und Plattform-Bindings |
| Desktop | Tauri 2 mit Rust-Host und TypeScript-UI; optionale Tray-App als Sync- und Passkey-Broker |
| Android | Kotlin + Jetpack Compose, Rust-Core über UniFFI |
| Browser | TypeScript (Manifest V3), Rust-Core als WebAssembly, Native Messaging zur Desktop-App |
| P2P-Sync | `iroh` 1.7 (QUIC, NAT-Traversal, konfigurierbare/selfhosted Relays nur als verschlüsselter Transport-Fallback) |
| Verschlüsselung | XChaCha20-Poly1305, Argon2id, hybrid X25519 + ML-KEM-768, hybrid Ed25519 + ML-DSA-65 |
| Lizenz | GPL-3.0-or-later (`GPL-3.0-or-later`, siehe [`LICENSE`](LICENSE)) |

## Plattformen und Passkeys

| Plattform | v1.0-Umfang | Einschränkung |
|---|---|---|
| Windows 11 | Desktop-App, Passkey-Provider über Plugin-API | Paketierte App (MSIX) nötig; in M0 zu prüfen |
| macOS 14+ | Desktop-App, Passkey-Provider über native App-Extension | Zusätzlicher Swift-Anteil |
| Linux | Desktop-App, Passkeys über Chromium-Extension | Keine OS-weite Passkey-Provider-API |
| Android 14+ | App, Autofill, Credential Manager für Passwörter und Passkeys | Zuverlässig ab Android 15 / GMS-zertifiziert; OEM-Matrix testen |
| Chrome/Chromium | Extension mit Autofill, TOTP, Passkey-Provider | Sync über Desktop-Broker |
| Firefox | Extension mit Autofill, TOTP, Passkey-Verwaltung | Kein WebAuthn-Provider-API für fremde Websites (Stand Dezember 2026) |

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Meilensteine M0–M7, Exit-Kriterien, Definition of Done, offene Entscheidungen |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Systemarchitektur, Komponenten, Datenmodell, Plattformgrenzen |
| [`docs/crypto-spec.md`](docs/crypto-spec.md) | Krypto-Suite, Schlüsselhierarchie, Envelopes, Key Lifecycle (Entwurf) |
| [`docs/sync-protocol.md`](docs/sync-protocol.md) | Paarung, Merge-Modell, Sync-Sitzung, Widerruf (Entwurf) |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, Angreifer, Trust Boundaries, Risiken (Entwurf) |
| [`docs/vault-format.md`](docs/vault-format.md) | Kanonisches CBOR, Item-/Ordner-Payloads v1, Container, Grenzwerte, Golden Vector |
| [`docs/import-export.md`](docs/import-export.md) | Import-/Exportformate, Mapping-Tabellen, Sicherheitsregeln, offene Formate |
| [`docs/adr/`](docs/adr/README.md) | Architecture Decision Records |
| [`docs/README.md`](docs/README.md) | Dokumentationsindex, Konventionen, Umsetzungsstand |
| [`spikes/README.md`](spikes/README.md) | M0-Spikes: Transport, Tauri, Passkey- und Plattformstatus |
| [`spikes/crypto-benchmark.md`](spikes/crypto-benchmark.md) | Erste Desktop-Messwerte und Erkenntnisse zu den Krypto-Bausteinen |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Beiträge, DCO, ADR-Prozess |
| [`SECURITY.md`](SECURITY.md) | Umgang mit Sicherheitslücken |

Die Dokumentation wird zunächst auf Deutsch geführt. Eine englische Fassung ist vor dem ersten öffentlichen Release vorgesehen.

## Mitmachen und Sicherheit

Das Projekt steht am Anfang der Planung. Beiträge zu Dokumentation, Bedrohungsmodell und Spezifikation sind willkommen, sobald das öffentliche Repository eingerichtet ist.

- Sicherheitslücken bitte **nicht** über öffentliche Issues melden, sondern gemäß [`SECURITY.md`](SECURITY.md).
- Architekturänderungen werden als ADR in [`docs/adr/`](docs/adr/README.md) festgehalten.
- Beiträge werden unter der GPL-3.0-or-later eingereicht und per Developer Certificate of Origin (`Signed-off-by`) bestätigt.

## Lizenz

Copyright (C) 2026 die Safeky-Beitragenden.

Safeky ist freie Software: Du kannst es unter den Bedingungen der **GNU General Public License, Version 3 oder jeder späteren Version (GPL-3.0-or-later)** weiterverbreiten und/oder verändern. Der vollständige Lizenztext befindet sich in [`LICENSE`](LICENSE).

Die Software wird ohne jegliche Gewährleistung bereitgestellt, auch ohne die implizite Gewährleistung der Marktgängigkeit oder Eignung für einen bestimmten Zweck. Siehe den Lizenztext für Details.

Der Name „Safeky“ und ein eventuelles Logo sind nicht Teil der Softwarelizenz; eine separate Markenrichtlinie wird vor dem ersten Release ergänzt.
