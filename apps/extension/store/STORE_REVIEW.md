<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Store-Review-Checkliste (Chrome Web Store / Firefox Add-ons)

Stand: 19. Dezember 2026. Diese Checkliste dokumentiert die Anforderungen für
die Einreichung der Manifest-V3-Erweiterung; die eigentliche Store-Einreichung,
Signierung/Veröffentlichung und die Prüfung durch den Store sind externe
Schritte außerhalb dieses Repositories.

## Single Purpose

Safeky ist ein lokaler Passwortmanager: Er speichert Zugangsdaten, TOTP-Secrets
und Passkeys verschlüsselt in einem lokalen Vault, füllt passende Zugangsdaten
auf ausdrückliche Nutzeraktion in Webformulare ein, erfasst neu abgeschickte
Logins zur Speicherung und exportiert/importiert verschlüsselte `.safeky`-Backups.
Die optionale Desktop-Brücke meldet den Status der Safeky-Desktop-App und stößt
deren P2P-Sync an.

## Berechtigungen und Begründung

| Berechtigung | Begründung |
|---|---|
| `activeTab`, `tabs` | Origin/Tab-URL der aktiven Seite für exakte Autofill-Zuordnung, Formular-Speicherung und RP-Prüfung des Passkey-Providers; keine Weitergabe. |
| `storage` | Lokale Speicherung des verschlüsselten `.safeky`-Containers und gerätelokaler Einstellungen (Theme, Passkey-Provider-Schalter). |
| `scripting` | Fallback-Injektion des Content-Scripts für Autofill nach Nutzeraktion; deklaratives Content-Script für Formular-Submit-Erfassung auf http/https. |
| `clipboardWrite` | Explizites Kopieren von Benutzername/Passwort/TOTP/Recovery-Code auf Klick. |
| `webAuthenticationProxy` (nur Chrome/Chromium) | Opt-in-Passkey-Provider-Beta; standardmäßig deaktiviert. |
| `nativeMessaging` | Optionale Desktop-Brücke über lokal registrierten Native-Messaging-Host; kein Netzwerkzugriff. |

`host_permissions` werden bewusst nicht deklariert; die deklarierten
`content_scripts` matchen ausschließlich `http://*/*` und `https://*/*`.

## Remote Code

Es wird kein Remote-Code geladen oder ausgeführt. Der Rust-Core wird als
gebündeltes WebAssembly-Modul (`safeky_wasm_bg.wasm`) mitgeliefert; die CSP
erlaubt nur `'self'` und `'wasm-unsafe-eval'` für WebAssembly.

## Daten- und Datenschutzangaben

- Keine Sammlung/Verkauf/Weitergabe von Nutzerdaten, keine Telemetrie, keine
  Analytics, keine Werbung, kein Safeky-Konto/Server.
- Firefox-Manifest: `browser_specific_settings.gecko.data_collection_permissions`
  mit `required: ["none"]`.
- Datenschutzerklärung: [`../PRIVACY.md`](../PRIVACY.md) (für die Store-Einreichung
  unter einer öffentlichen URL zu hosten).

## Prüfer-Hinweise (Reviewer Notes)

- Erweiterung entpackt laden (`dist/chrome` bzw. `dist/firefox` nach
  `npm install && npm run build`).
- Vault über das Popup erstellen (Master-Passphrase mindestens 12 Zeichen);
  Recovery-Code einmalig anzeigen und bestätigen.
- Auf einer `http://localhost`-Testseite mit Login-Formular: Login über das
  Popup speichern, „Ausfüllen“ testen, Formular absenden und gespeicherten
  Kandidaten übernehmen.
- Backup über „Backup & Wiederherstellung“ exportieren und in einem frischen
  Browserprofil über „Vorhandenes Backup importieren“ wiederherstellen.
- Optional (Chrome/Chromium): In den Erweiterungseinstellungen die
  Passkey-Provider-Beta aktivieren; WebAuthn-Erstellung/-Nutzung auf
  `http://localhost` testen. Es werden keine Daten an Dritte gesendet.
- Die Desktop-Brücke ist optional; ohne installierten Native-Messaging-Host
  meldet die Popup-UI „Native Host nicht installiert“.

## Nachweise im Repository

- `npm run build` – baut WASM-Bindings, prüft TypeScript, erzeugt `dist/chrome`
  und `dist/firefox`.
- `npm test` – Node-Unit-Tests (Autofill-Feldauswahl, Base64, Themes,
  Kandidaten-Lifecycle) und WASM-Smoke-Test.
- `npm run test:e2e` – Browser-E2E mit Chromium-basiertem Browser (Edge/Chrome):
  Vault-Onboarding, Backup-Export/-Import, Login-Speichern, Autofill/TOTP,
  Origin-Negativtest, Formular-Submit-Erfassung, Passkey-Create/Get über
  `webAuthenticationProxy` (Beta), Lock/Unlock, Optionsseite.
- `npm run check:contrast` und `npm run check:a11y` – Theme-Kontrast (WCAG 2.2
  AA) und statische Barrierefreiheits-Guardrails.
- `cargo test --workspace` und `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml`
  – inklusive Bridge-Protokoll/Desktop-Broker-Tests.

## Offene externe Schritte

- Store-Konten, öffentliche Datenschutz-URL, Screenshots/Promo-Assets,
  Einreichung und Store-Review.
- Code-Signing/Paketierung der Desktop-App mit Native-Messaging-Host-Registrierung
  im Installer (der Entwickler-Installer `scripts/install-native-host.mjs`
  registriert Host-Manifest und Browser-Registry-Einträge für den aktuellen
  Benutzer).
