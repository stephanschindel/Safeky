<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Desktop (Tauri 2, Alpha-Entwurf)

Native Desktop-Shell für Windows, macOS und Linux mit gemeinsamem Rust-Core, Pairing-UI, Sync-Verwaltung und Tray-Agent. Die App ist ein früher Alpha-Entwurf (M2/M3): Krypto und Protokoll sind nicht extern auditiert, Passkey-Provider/MSIX und Backup-/Import-UI fehlen noch.

## Starten und bauen

Voraussetzungen: Rust 1.91+, Node.js 20+ (nur für die Tauri-CLI), WebView2 (Windows) bzw. WebKitGTK (Linux) / WKWebView (macOS).

```powershell
cd apps/desktop
npm install
npm run dev              # Entwicklungsmodus mit Hot-Reload der Tauri-CLI
npm run build:debug      # Debug-Binary ohne Installer: src-tauri/target/debug/safeky-desktop.exe
npx tauri build          # Release-Bundle (NSIS/MSI bzw. Plattform-Bundle); MSIX folgt in M6
```

Backend-Tests (Vault-CRUD, Pairing, Sync, Widerruf, Epochenrotation, QR/Adresshinweise):

```powershell
cd apps/desktop/src-tauri
cargo test
cargo clippy --all-targets -- -D warnings
```

Die App liegt bewusst außerhalb des Root-Cargo-Workspaces (`exclude = ["apps/desktop/src-tauri"]` in der Root-`Cargo.toml`), nutzt aber die Core-Crates per Pfad.

## Funktionen (Alpha-Stand)

- **Onboarding:** Neuen persönlichen Vault anlegen oder als neues Gerät per Einladung paaren (Einladungstext/QR, SAS auf beiden Geräten, einmalige Schlüsselübergabe). Recovery-Code wird einmalig angezeigt und kann kopiert werden.
- **Entsperren/Sperren:** Master-Passphrase über Argon2id, Vault bleibt bis zum Sperren/Beenden im Speicher; Schließen des Fensters blendet es in den Tray aus.
- **Einträge:** Logins (Titel, Benutzername, Passwort mit Anzeigen/Kopieren, URL, Notizen) und sichere Notizen anlegen, bearbeiten, löschen und durchsuchen. Löschungen erzeugen Tombstones für den Sync.
- **Pairing:** Einladung mit QR-Code, Gültigkeitsdauer und kopierbarem Text; Polling des Pairing-Status; SAS-Bestätigung auf dem Bestandsgerät; automatischer Peer-Eintrag nach dem Erstsync.
- **Sync & Geräte:** Geräteliste mit Status, Widerruf mit Schlüsselrotation (Passphrase + Recovery-Code erforderlich), Peer-Verwaltung mit Adresshinweisen (`ip:`/`relay:` oder manuell), manueller „Jetzt synchronisieren“-Abruf, Anzeige des letzten Sync-Ergebnisses und gelernter Peer-Adressen.
- **Konflikte:** Feldkonflikte mit Wertauswahl sowie Lösch-/Bearbeiten-Konflikte (Behalten vs. endgültig Löschen) werden sichtbar gemacht und aufgelöst.
- **Epochenwechsel:** Erhält ein aktives Gerät per Sync neue Epochenschlüssel (nach Widerruf eines anderen Geräts), werden die lokalen Schlüssel mit Passphrase und Recovery-Code umgestellt; ohne bekannten Recovery-Code fragt die UI danach.
- **Einstellungen:** Gerätename, Custom-Relays (kein `N0`-Preset, kein Standard-Relay), automatisches Sync-Intervall (Sekunden, 0 = aus), Farbschema (System/Hell/Dunkel/Hoher Kontrast), lokale IDs und Pfade. Relay-Änderungen werden beim nächsten Entsperren/Neustart wirksam.
- **Tray-Agent:** Tray-Icon mit Menü „Fenster anzeigen“, „Jetzt synchronisieren“, „Sperren“, „Beenden“; Linksklick öffnet das Fenster; Schließen blendet in den Tray aus; Tooltip zeigt Sperr-/Sync-Status; Hintergrund-Sync läuft bei entsperrtem Vault und konfigurierten Peers im eingestellten Intervall.

## Architektur

- `ui/` – statisches HTML/CSS/JS ohne externe Ressourcen; strikte CSP, keine Inline-Skripte, keine Tauri-Plugins außer `core:default`. Zugriff nur über explizit registrierte Commands.
- `src-tauri/src/backend.rs` – Vault-/Sync-Zustand, verschlüsselter SQLite-Sync-Store, Settings/Peer-Hints, Pairing- und Sync-Orchestrierung, atomare Dateispeicherung.
- `src-tauri/src/main.rs` – Tauri-Commands, Tray-Aufbau, Fenster-/Close-Handling, Hintergrund-Sync-Schleife, Event-Emission (`state-changed`, `sync-finished`).
- Solange der Vault entsperrt ist, hält die App **einen langlebigen iroh-Endpunkt** mit stabilem Transport-Schlüssel (`settings.json`, nur Transportidentität – kein Vault-Schlüssel). Dadurch bleiben Adressen für Tray-Sync und Peer-Hinweise innerhalb der Laufzeit gültig; nach einem Neustart helfen mDNS, Relay-URLs oder gelernte Adresshinweise.
- Datenverzeichnis: `%APPDATA%/org.safeky.desktop` (Windows) bzw. das plattformspezifische App-Datenverzeichnis mit `vault.safeky`, `sync.db` und `settings.json`. RootKey/VaultKey werden nie in `sync.db` oder `settings.json` gespeichert; `settings.json` enthält den Transport-Schlüssel im Klartext (nur Transportidentität, schützt keine Vault-Daten).

## Sicherheits- und Entwurfsgrenzen

- Keine Produktionsreife: Krypto/Protokoll sind Entwurf und nicht extern auditiert; Argon2-Parameter sind Produktionsdefaults (64 MiB, t=3, p=1).
- Die Master-Passphrase bleibt während der entsperrten Sitzung im Speicher, damit eine Epochenrotation (Widerruf durch ein anderes Gerät) lokal neu wrappen kann; beim Sperren/Beenden wird sie zeroized.
- Kein Auto-Lock-Timer, kein Clipboard-Auto-Clear, keine Benachrichtigungen bei Hintergrund-Sync-Fehlern außer Tooltip/Event.
- Kein Import/Export in der GUI, kein Passwort-Generator, kein TOTP-Editor, keine Ordner-/Anhangsverwaltung, keine Passwort-Historie, kein Backup-/Restore-Assistent (M2-Rest).
- Kein Windows-Passkey-Provider/MSIX und keine macOS-App-Extension (M6); nur Windows-Build und Start wurden in dieser Umgebung geprüft, macOS/Linux-Builds sind offen.
- Echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests stehen aus; mDNS-Tests sind nicht als automatisierter LAN-Test beansprucht.

## Verifikation (Windows 11, Build 26200)

- `cargo clippy --all-targets -- -D warnings`: sauber.
- `cargo test`: 3 Backend-Tests grün (Adresshinweise/QR/Hex; Vault-CRUD, Lock/Unlock, Settings/Peers; Pairing, bidirektionaler Sync, Widerruf mit Epochenrotation dreier Geräte).
- `npx tauri build --debug --no-bundle`: baut `src-tauri/target/debug/safeky-desktop.exe`.
- Start geprüft: Prozess läuft, Fenstertitel „Safeky“, `Responding=True`; Tray-Aufbau ohne Fehler.

## Bezug

- [`docs/adr/0002-tauri-desktop.md`](../../docs/adr/0002-tauri-desktop.md)
- [`docs/adr/0006-pairing-device-list-revocation.md`](../../docs/adr/0006-pairing-device-list-revocation.md)
- [`docs/adr/0007-relay-discovery-strategy.md`](../../docs/adr/0007-relay-discovery-strategy.md)
- [`docs/ROADMAP.md`](../../docs/ROADMAP.md)
