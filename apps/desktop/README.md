<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Desktop (Tauri 2, Alpha-Entwurf)

Native Desktop-Shell für Windows, macOS und Linux mit gemeinsamem Rust-Core, Pairing-UI, Sync-Verwaltung und Tray-Agent. Die App ist ein früher Alpha-Entwurf (M2/M3): Krypto und Protokoll sind nicht extern auditiert, Passkey-Provider/MSIX und Backup-/Import-UI fehlen noch.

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

Die App liegt bewusst außerhalb des Root-Cargo-Workspaces (`exclude = ["apps/desktop/src-tauri"]` in der Root-`Cargo.toml`), nutzt aber die Core-Crates per Pfad. Plattformspezifische Tauri-Konfigurationen: `tauri.windows.conf.json`, `tauri.macos.conf.json`, `tauri.linux.conf.json`. GitHub-Actions-Workflow: [`.github/workflows/desktop-build.yml`](../../.github/workflows/desktop-build.yml) (Linux deb+AppImage, macOS Universal, Windows NSIS).

## Funktionen (Alpha-Stand)

- **Onboarding:** Neuen persönlichen Vault anlegen oder als neues Gerät per Einladung paaren (Einladungstext/QR, SAS auf beiden Geräten, einmalige Schlüsselübergabe). Recovery-Code wird einmalig angezeigt und kann kopiert werden.
- **Entsperren/Sperren:** Master-Passphrase über Argon2id, Vault bleibt bis zum Sperren/Beenden im Speicher; Schließen des Fensters blendet es in den Tray aus.
- **Einträge:** Logins (Titel, Benutzername, Passwort mit Anzeigen/Kopieren und Generator, URL, TOTP als otpauth-URI/Base32-Secret mit Code-Anzeige/Aktualisieren/Kopieren, Passwort-Historie) und sichere Notizen anlegen, bearbeiten, löschen und durchsuchen. Ordner anlegen, Einträge zuordnen und nach Ordner filtern. Löschungen erzeugen Tombstones für den Sync.
- **Backup & Restore:** Verschlüsseltes `.safeky`-Backup über nativen Speichern-Dialog; Wiederherstellen in einen leeren/gesperrten oder bestehenden Vault (mit Warnung; Sync-Store bleibt bei kompatiblen Schlüsseln/Epoche erhalten); Backup zusammenführen mit Vorschau, optionalem „neuere Version bei gleicher ID übernehmen“ und Konfliktbericht; Backup-Wiederherstellung auch direkt vom Sperr-/Onboarding-Bildschirm.
- **Import/Export:** Import aus Bitwarden JSON (unverschlüsselt), CSV, 1Password 1PUX und KeePass KDBX (Passwort/Keyfile) mit Vorschau, Warnungen, Dublettenhinweisen und Import in einen eigenen Ordner; Klartext-Export nach Bitwarden JSON/CSV nur nach erneuter Passphrase-Bestätigung und mit Warnhinweis.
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
- Solange der Vault entsperrt ist, hält die App **einen langlebigen iroh-Endpunkt** mit stabilem Transport-Schlüssel (`settings.json`, nur Transportidentität – kein Vault-Schlüssel). Dadurch bleiben Adressen für Tray-Sync und Peer-Hinweise innerhalb der Laufzeit gültig; nach einem Neustart helfen mDNS, Relay-URLs oder gelernte Adresshinweise.
- Datenverzeichnis: `%APPDATA%/org.safeky.desktop` (Windows) bzw. das plattformspezifische App-Datenverzeichnis mit `vault.safeky`, `sync.db` und `settings.json`. RootKey/VaultKey werden nie in `sync.db` oder `settings.json` gespeichert; `settings.json` enthält den Transport-Schlüssel im Klartext (nur Transportidentität, schützt keine Vault-Daten).

## Sicherheits- und Entwurfsgrenzen

- Keine Produktionsreife: Krypto/Protokoll sind Entwurf und nicht extern auditiert; Argon2-Parameter sind Produktionsdefaults (64 MiB, t=3, p=1).
- Die Master-Passphrase bleibt während der entsperrten Sitzung im Speicher, damit eine Epochenrotation (Widerruf durch ein anderes Gerät) lokal neu wrappen kann; beim Sperren/Beenden wird sie zeroized. Auto-Lock entfernt die Sitzung nach Inaktivität (Standard 15 Minuten).
- Clipboard-Auto-Clear ist best effort (30 s, nur bei fokussiertem Fenster) und kein OS-weiter Clipboard-Schutz; keine Benachrichtigungen bei Hintergrund-Sync-Fehlern außer Tooltip/Event.
- Ordner werden lokal gespeichert; die Ordner-Metadaten selbst werden noch nicht über den Sync-Kern synchronisiert (Items tragen zwar ihre Ordner-ID, Peer-Geräte kennen den Ordnernamen ggf. nicht). Ordner-Hierarchien/Umbenennen/Löschen in der GUI fehlen.
- Passkeys, Anhänge, Karten- und Identitätsdaten werden in der Detailansicht nur lesend angezeigt (inkl. Custom Fields und Tags); Anlegen/Bearbeiten, Passkey-Provider und Anhangs-Blobs fehlen in der GUI noch.
- Backup-Merge arbeitet auf Item-Ebene (updated_at-Vergleich bei Option „neuere Version übernehmen“), nicht auf kausalem Feld-Merge; Backup/Restore enthält keine Sync-Geräteliste (Sync-Store wird bei inkompatiblen Schlüsseln neu aufgebaut).
- Kein Windows-Passkey-Provider/MSIX und keine macOS-App-Extension (M6). Windows-Build und Start sind lokal geprüft; macOS-/Linux-Buildkonfiguration, plattformspezifische Tauri-Configs und CI-Workflow sind vorhanden, plattformspezifische Smoke-Tests (Tray, Dateidialoge, Gatekeeper/Notarisierung, Paketinstallation) stehen noch aus.
- Linux-Tray benötigt einen AppIndicator-Host; ohne Tray startet die App trotzdem und schließt normal beim Fenster-Schließen. Unix-Dateiberechtigungen werden auf `0700` (Datenverzeichnis) und `0600` (Vault, Sync-Store, Settings, Backups/Exporte) gesetzt.
- Echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests stehen aus; mDNS-Tests sind nicht als automatisierter LAN-Test beansprucht.

## Verifikation (Windows 11, Build 26200)

- `cargo clippy --all-targets -- -D warnings`: sauber.
- `node scripts/check-contrast.mjs`: alle Farbpaare in Hell/Dunkel/Hoher Kontrast ≥ 4,5:1 (WCAG AA).
- `cargo test`: 4 Backend-Tests grün (Adresshinweise/QR/Hex; Vault-CRUD inkl. TOTP, Generator, Ordner, Passwort-Historie, Lock/Unlock, Settings/Auto-Lock, Peers; Backup/Restore/Merge und Import/Export mit Bitwarden-JSON/CSV-Vorschau; Pairing, bidirektionaler Sync, Widerruf mit Epochenrotation dreier Geräte).
- `npx tauri build --debug --no-bundle`: baut `src-tauri/target/debug/safeky-desktop.exe`.
- Start geprüft: Prozess läuft, Fenstertitel „Safeky“, `Responding=True`; Tray-Aufbau ohne Fehler.

## Bezug

- [`docs/adr/0002-tauri-desktop.md`](../../docs/adr/0002-tauri-desktop.md)
- [`docs/adr/0006-pairing-device-list-revocation.md`](../../docs/adr/0006-pairing-device-list-revocation.md)
- [`docs/adr/0007-relay-discovery-strategy.md`](../../docs/adr/0007-relay-discovery-strategy.md)
- [`docs/ROADMAP.md`](../../docs/ROADMAP.md)
