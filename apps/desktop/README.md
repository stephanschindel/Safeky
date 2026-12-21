<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Desktop (Tauri 2, Alpha-Entwurf)

Native Desktop-Shell für Windows, macOS und Linux mit gemeinsamem Rust-Core, Pairing-UI, Sync-Verwaltung, Tray-Agent und nativen Passkey-Providern (M6). Die App ist ein früher Alpha-Entwurf (M2/M3/M6): Ein externes Audit wurde bewusst nicht beauftragt (interne/KI-gestützte Prüfung, Restrisiko dokumentiert in [`docs/reviews/2026-12-19-internal-deep-review.md`](../../docs/reviews/2026-12-19-internal-deep-review.md)); die plattformabhängigen Smoke-Tests, Signierung/Notarisierung und die echte OS-/Browser-Testmatrix der Passkey-Provider stehen noch aus.

## Starten und bauen

Voraussetzungen: Rust 1.91+, Node.js 20+ (nur für die Tauri-CLI), WebView2 (Windows) bzw. WebKitGTK 4.1 (Linux) / WKWebView (macOS). Plattformspezifische Systempakete, Bundle-Ausgaben, Signierungshinweise und der CI-Workflow stehen in [`BUILDING.md`](BUILDING.md).

```powershell
cd apps/desktop
npm install
npm run dev              # Entwicklungsmodus mit Hot-Reload der Tauri-CLI
npm run build:debug      # Debug-Binary ohne Installer: src-tauri/target/debug/safeky-desktop.exe
npm run build            # Host-Release-Bundle (Windows NSIS, macOS app/dmg, Linux deb/AppImage)
npm run build:win        # Windows NSIS
npm run build:mac        # macOS Universal (arm64 + x86_64) App + DMG
npm run build:linux      # Linux deb + AppImage
```

Backend-Tests (Vault-CRUD, Pairing, Sync, Widerruf, Epochenrotation, Backup/Import/Export, QR/Adresshinweise):

```powershell
cd apps/desktop/src-tauri
cargo test
cargo clippy --all-targets -- -D warnings
```

Die App liegt bewusst außerhalb des Root-Cargo-Workspaces (`exclude = ["apps/desktop/src-tauri"]` in der Root-`Cargo.toml`), nutzt aber die Core-Crates per Pfad. Plattformspezifische Tauri-Konfigurationen: `tauri.windows.conf.json`, `tauri.macos.conf.json`, `tauri.linux.conf.json`. GitHub-Actions-Workflow: [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (Linux deb+AppImage, macOS Universal, Windows NSIS).

## Funktionen (Alpha-Stand)

- **Onboarding:** Neuen persönlichen Vault anlegen oder als neues Gerät per Einladung paaren (Einladungstext/QR, SAS auf beiden Geräten, einmalige Schlüsselübergabe). Recovery-Code wird einmalig angezeigt und kann kopiert werden.
- **Entsperren/Sperren:** Master-Passphrase über Argon2id, Vault bleibt bis zum Sperren/Beenden im Speicher; Schließen des Fensters blendet es in den Tray aus.
- **Einträge:** Logins (Titel, Benutzername, Passwort mit Anzeigen/Kopieren und Generator, URL, TOTP als otpauth-URI/Base32-Secret mit Code-Anzeige/Aktualisieren/Kopieren, Passwort-Historie, Passkeys hinzufügen/entfernen), sichere Notizen, Karten und Identitäten anlegen/bearbeiten/löschen und durchsuchen. Debug-Ausgaben von Modell- und Detailtypen redigieren Geheimnisse. Ordner mit Hierarchie anlegen, umbenennen, verschieben, löschen (Einträge bleiben erhalten), Einträge zuordnen und nach Ordner filtern; Ordner-Metadaten werden über den Sync-Kern zwischen Geräten synchronisiert.
- **Anhänge:** Dateien bis 16 MiB pro Datei (max. 64 MiB gesamt pro Vault) an jeden Eintrag hängen, verschlüsselt im Vault und im Sync-Store speichern, über Sync-Bundles an Peers übertragen, herunterladen und entfernen. Anhangs-Metadaten (`AttachmentRef`) bleiben Teil des synchronisierten Item-Payloads.
- **Backup & Restore:** Verschlüsseltes `.safeky`-Backup über nativen Speichern-Dialog; Wiederherstellen in einen leeren/gesperrten oder bestehenden Vault (mit Warnung; Sync-Store bleibt bei kompatiblen Schlüsseln/Epoche erhalten); Backup zusammenführen mit Vorschau, optionalem „neuere Version bei gleicher ID übernehmen“ und Konfliktbericht; Backup-Wiederherstellung auch direkt vom Sperr-/Onboarding-Bildschirm.
- **Import/Export:** Import aus Bitwarden JSON (unverschlüsselt und passwortgeschützt verschlüsselt), CSV (Chrome/Edge/Firefox/LastPass/1Password/Bitwarden/Apple/generisch), 1Password 1PUX (inkl. Dokument-/Datei-Anhängen) und KeePass KDBX (Passwort/Keyfile; inkl. Gruppenhierarchie, Historie, Zeitstempeln und Anhängen) mit Vorschau, Warnungen, Dublettenhinweisen, Quellordner-Hierarchie unter dem Import-Ordner und verschlüsselter Übernahme extrahierter Anhänge; Klartext-Export nach Bitwarden JSON/CSV nur nach erneuter Passphrase-Bestätigung und mit Warnhinweis.
- **Pairing:** Einladung mit QR-Code, Gültigkeitsdauer und kopierbarem Text; Polling des Pairing-Status; SAS-Bestätigung auf dem Bestandsgerät; automatischer Peer-Eintrag nach dem Erstsync.
- **Sync & Geräte:** Geräteliste mit Status, Widerruf mit Schlüsselrotation (Passphrase + Recovery-Code erforderlich), Peer-Verwaltung mit Adresshinweisen (`ip:`/`relay:` oder manuell), manueller „Jetzt synchronisieren“-Abruf, Anzeige des letzten Sync-Ergebnisses und gelernter Peer-Adressen.
- **Konflikte:** Feldkonflikte mit Wertauswahl sowie Lösch-/Bearbeiten-Konflikte (Behalten vs. endgültig Löschen) werden sichtbar gemacht und aufgelöst.
- **Epochenwechsel:** Erhält ein aktives Gerät per Sync neue Epochenschlüssel (nach Widerruf eines anderen Geräts), werden die lokalen Schlüssel mit Passphrase und Recovery-Code umgestellt; ohne bekannten Recovery-Code fragt die UI danach.
- **Einstellungen & Schutz:** Gerätename, Custom-Relays (kein `N0`-Preset, kein Standard-Relay), automatisches Sync-Intervall (Sekunden, 0 = aus), Auto-Lock nach Inaktivität (Minuten, 0 = aus, Standard 15), Farbschema (System/Hell/Dunkel/Hoher Kontrast), lokale IDs und Pfade. Relay-Änderungen werden beim nächsten Entsperren/Neustart wirksam. Sensible Clipboard-Inhalte (Passwörter, TOTP-Codes, Recovery-Code) werden nach 30 s best-effort geleert, sofern das Fenster den Fokus hat.
- **Tray-Agent:** Tray-Icon mit Menü „Fenster anzeigen“, „Jetzt synchronisieren“, „Sperren“, „Beenden“; Linksklick öffnet das Fenster; Schließen blendet in den Tray aus; Tooltip zeigt Sperr-/Sync-Status; Hintergrund-Sync läuft bei entsperrtem Vault und konfigurierten Peers im eingestellten Intervall; Auto-Lock greift auch im Hintergrund.

## Architektur

- `ui/` – statisches HTML/CSS/JS ohne externe Ressourcen; strikte CSP, keine Inline-Skripte, keine Tauri-Plugins außer `core:default`. Zugriff nur über explizit registrierte Commands.
- `src-tauri/src/backend.rs` – Vault-/Sync-Zustand, verschlüsselter SQLite-Sync-Store, Settings/Peer-Hints, Pairing- und Sync-Orchestrierung, atomare Dateispeicherung.
- `src-tauri/src/main.rs` – Tauri-Commands, Tray-Aufbau, Fenster-/Close-Handling, Hintergrund-Sync-Schleife, Event-Emission (`state-changed`, `sync-finished`).
- `src-tauri/src/broker.rs` – authentifizierter lokaler IPC-Broker (Named Pipe bzw. Unix-Socket, Token-Datei, macOS-App-Group-Spiegelung) für Extension-Bridge und Passkey-Provider.
- `crates/safeky-passkey` – gemeinsame WebAuthn-/CTAP2-ES256-Logik; `apps/desktop/windows-provider` – Windows-COM-Provider (vom Root-Workspace ausgeschlossen); `apps/desktop/macos/CredentialProvider` – Swift-Extension-Quellen.
- Solange der Vault entsperrt ist, hält die App **einen langlebigen iroh-Endpunkt** mit stabilem Transport-Schlüssel (`settings.json`, nur Transportidentität – kein Vault-Schlüssel). Dadurch bleiben Adressen für Tray-Sync und Peer-Hinweise innerhalb der Laufzeit gültig; nach einem Neustart helfen mDNS, Relay-URLs oder gelernte Adresshinweise.
- Datenverzeichnis: `%APPDATA%/org.safeky.desktop` (Windows) bzw. das plattformspezifische App-Datenverzeichnis mit `vault.safeky`, `sync.db` und `settings.json`. RootKey/VaultKey werden nie in `sync.db` oder `settings.json` gespeichert; `settings.json` enthält den Transport-Schlüssel im Klartext (nur Transportidentität, schützt keine Vault-Daten).

## Sicherheits- und Entwurfsgrenzen

- Keine Produktionsreife: Krypto/Protokoll sind Entwurf; ein externes Audit wurde bewusst nicht beauftragt. Argon2id wird auf 64 MiB Basis mit kalibrierten Zeitkosten (3..16) verwendet. Die Findings des internen Reviews sind adressiert; die vertiefte interne Tiefenprüfung ist in [`docs/reviews/2026-12-19-internal-deep-review.md`](../../docs/reviews/2026-12-19-internal-deep-review.md) dokumentiert (Restrisiko akzeptiert).
- Die Master-Passphrase bleibt während der entsperrten Sitzung im Speicher, damit eine Epochenrotation (Widerruf durch ein anderes Gerät) lokal neu wrappen kann; beim Sperren/Beenden wird sie zeroized. Auto-Lock entfernt die Sitzung nach Inaktivität (Standard 15 Minuten).
- Clipboard-Auto-Clear ist best effort (30 s, nur bei fokussiertem Fenster) und kein OS-weiter Clipboard-Schutz; keine Benachrichtigungen bei Hintergrund-Sync-Fehlern außer Tooltip/Event.
- Ordner-Metadaten werden über den Sync-Kern als kausale Dokumente synchronisiert; die UI zeigt Ordnerkonflikte noch nicht als eigenen Dialog, und gelöschte Anhangs-Blobs werden lokal entfernt, aber nicht per Tombstone im Sync-Bundle bereinigt (verwaiste Blobs können auf Peers verbleiben).
- **Native Passkey-Provider (M6):** `crates/safeky-passkey` implementiert ES256-Erstellung (`fmt: none`, COSE EC2/P-256, AAGUID, Backup-Flags) und Assertions-Signaturen mit Sign-Counter sowie CTAP2-CBOR. Der Desktop-Broker bietet die authentifizierten Methoden `passkey_status`, `passkeys_list`, `passkey_create` und `passkey_get` (User-Verification-Pflicht, entsperrter Vault, Persistenz/Sync). Unter Windows stellt `apps/desktop/windows-provider` den COM-Server `IPluginAuthenticator` (Windows Hello, Request-/UV-Signaturprüfung, Lock-Status, Cancel, Credential-Metadaten-Sync) bereit; `scripts/build-windows-msix.ps1` paketiert Desktop-App und Provider mit COM-`ExeServer`-Manifest als MSIX. Unter macOS liegen die Swift-Quellen der Credential-Provider-Extension (`ProvidesPasskeys`, Unix-Socket/Token im App-Group-Container) unter `macos/CredentialProvider`. Die GUI kann Passkey-Metadaten und opaque Private Keys weiterhin manuell importieren/erfassen, anzeigen und entfernen. Anhänge sind auf 16 MiB pro Datei bzw. 64 MiB gesamt begrenzt.
- Backup-Merge arbeitet auf Item-Ebene (updated_at-Vergleich bei Option „neuere Version übernehmen“), nicht auf kausalem Feld-Merge; Ordnerhierarchie und referenzierte Anhänge werden dabei übernommen. Backup/Restore enthält keine Sync-Geräteliste (Sync-Store wird bei inkompatiblen Schlüsseln neu aufgebaut).
- Native Provider (ADR-0009): Windows-Provider/MSIX sind implementiert und getestet (COM/CTAP2/Signaturprüfung); die echte OS-/Browser-Testmatrix mit Windows Hello, macOS-Xcode-Einbettung/App-Group-Entitlements, Signierung/Notarisierung und Paketinstallation steht aus. Windows-Build und Start sind lokal geprüft; macOS-/Linux-Buildkonfiguration, plattformspezifische Tauri-Configs und CI-Workflow sind vorhanden, plattformspezifische Smoke-Tests (Tray, Dateidialoge, Gatekeeper/Notarisierung, Paketinstallation) sowie Code-Signing/Notarisierung stehen noch aus. Das formale Barrierefreiheits-Audit ist offen; automatisiert werden Kontrastpaare inkl. Fokusindikator geprüft, `:focus-visible` und `prefers-reduced-motion` sind umgesetzt.
- Linux-Tray benötigt einen AppIndicator-Host; ohne Tray startet die App trotzdem und schließt normal beim Fenster-Schließen. Unix-Dateiberechtigungen werden auf `0700` (Datenverzeichnis) und `0600` (Vault, Sync-Store, Settings, Backups/Exporte) gesetzt.
- Echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests stehen aus; mDNS-Tests sind nicht als automatisierter LAN-Test beansprucht.

## Verifikation (Windows 11, Build 26200)

- `cargo clippy --all-targets -- -D warnings`: sauber.
- `node scripts/check-contrast.mjs`: alle Farbpaare inkl. Fokusindikator in Hell/Dunkel/Hoher Kontrast ≥ 4,5:1 (WCAG AA).
- `node scripts/check-accessibility.mjs`: 12 statische Barrierefreiheits-Guardrails grün (Sprache, Viewport, Live-Regionen, Fokusindikator, Reduced Motion, Farbschemata, Dialog-Semantik); das formale Audit bleibt offen.
- Keine Secrets in Logs/Crash-Reports: Modell- und Detail-`Debug`-Ausgaben redigieren Klartext/Geheimnisse, Konfliktanzeige ersetzt Text/Bytes/Strukturen durch Längenangaben; Logging beschränkt sich auf Start-/Tray-Fehler ohne Vault-Inhalte.
- `cargo test`: 8 Backend-Tests grün (Adresshinweise/QR/Hex; Vault-CRUD inkl. TOTP, Generator, Ordner, Passwort-Historie, Lock/Unlock, Settings/Auto-Lock, Peers; Backup/Restore/Merge und Import/Export mit Bitwarden-JSON/CSV-Vorschau; Backup-Restore-Drill mit verschachtelten Ordnern, Passkey, Anhang, Recovery-Code-Wiederherstellung und Merge in einen fremden Vault; M2-Lücken mit Ordnerhierarchie, Karten/Identitäten, Passkeys, Anhängen und Import-Hierarchie; Pairing, bidirektionaler Sync mit Ordnern/Passkeys/Anhängen und Widerruf mit Epochenrotation dreier Geräte; Passkey-Provider-Erstellung/-Assertion mit User-Verification-Pflicht, Exclusion-Liste, Origin/RP-Bindung und Vault-Persistenz). `cargo test -p safeky-passkey`: 10 Unit-Tests grün (ES256-Signaturprüfung, CTAP2-Parsing/Encoding, Mutations-/Truncation-Robustheit). `cargo test` in `windows-provider`: CLSID-/Provider-Buildtest und Release-Build grün; der COM-/Windows-Hello-/MSIX-Durchlauf ist auf einer echten Windows-11-24H2/25H2-Maschine mit Signaturzertifikat und paketierter Installation zu prüfen. **21. Dezember 2026:** XcodeGen-/xcodebuild-Build und Ad-hoc-Einbettung der macOS-Credential-Provider-Extension in CI (`macos-15`) erfolgreich; im CI (`windows-latest`, Windows Server) wurden signiertes Test-MSIX, Installation, Paketstart und Artefakt-Upload erfolgreich geprüft, die Plugin-Registrierung wird auf Windows Server mangels Plugin-API erwartungsgemäß übersprungen. Lokal auf Windows 11 wurde ein signiertes MSIX gebaut und gepackt; Installation/Plugin-Registrierung erfordert eine elevated Sitzung (`scripts/test-windows-provider.ps1`).
- `npx tauri build --debug --no-bundle`: baut `src-tauri/target/debug/safeky-desktop.exe`.
- Start geprüft: Prozess läuft, Fenstertitel „Safeky“, `Responding=True`; Tray-Aufbau ohne Fehler.

## Bezug

- [`docs/adr/0002-tauri-desktop.md`](../../docs/adr/0002-tauri-desktop.md)
- [`docs/adr/0006-pairing-device-list-revocation.md`](../../docs/adr/0006-pairing-device-list-revocation.md)
- [`docs/adr/0007-relay-discovery-strategy.md`](../../docs/adr/0007-relay-discovery-strategy.md)
- [`docs/ROADMAP.md`](../../docs/ROADMAP.md)
