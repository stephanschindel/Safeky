<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Browser-Extensions (Manifest V3, Alpha-Entwurf)

Gemeinsame Codebasis für Chrome/Chromium und Firefox. Der lokale Vault läuft
vollständig offline über den Rust-Core als WebAssembly (`crates/safeky-wasm`,
`safeky-vault`, `safeky-crypto`, `safeky-model`, `safeky-otp`) und nutzt die
eingefrorenen v1-Formate aus [ADR-0008](../../docs/adr/0008-internal-format-freeze.md).
Die Master-Passphrase und entschlüsselte Geheimnisse bleiben im Speicher des
Extension-Hintergrunddienstes (Service Worker bzw. Event Page); gespeichert wird
nur der verschlüsselte `.safeky`-Container in `chrome.storage.local`.

## Voraussetzungen

- Rust 1.91+ mit Target `wasm32-unknown-unknown` (`rustup target add wasm32-unknown-unknown`)
- `wasm-bindgen` CLI **0.2.130** (passend zur Crate-Version), im `PATH` oder über
  `WASM_BINDGEN=/pfad/zu/wasm-bindgen`
- Node.js 22+ und npm

## Bauen und testen

```powershell
cd apps/extension
npm install
npm run build             # baut wasm32-Core, prüft TypeScript, baut dist/chrome und dist/firefox
npm test                  # Node-Unit-Tests (Autofill, Base64, Themes, Kandidaten) + WASM-Smoke-Test
npm run test:e2e          # Browser-E2E (Chromium/Edge/Chrome) inkl. Autofill, Backup, Passkey-Provider
npm run check:contrast    # WCAG-2.2-AA-Kontrastprüfung aller Themes
npm run check:a11y        # statische Barrierefreiheits-Guardrails für Popup/Options
npm run typecheck         # nur WASM-Build + tsc --noEmit
npm run install:native-host  # optional: baut/registriert die Desktop-Brücke (Native Messaging)
```

`npm run test:e2e` nutzt `playwright-core` mit einem Chromium-basierten Browser
(`SAFEKY_E2E_BROWSER` kann auf `chrome`/`msedge` zeigen). Der Test lädt
`dist/chrome` entpackt, prüft Vault-Onboarding, Backup-Export/-Import,
Login-Speichern, Autofill mit TOTP, Origin-Negativfall, Formular-Submit-Erfassung,
den echten Chrome-Passkey-Provider (`webAuthenticationProxy` Create/Get) und
Lock/Unlock. Zusätzlich: `cargo test -p safeky-bridge` testet Native-Host-
Protokoll und Host↔Broker-Weiterleitung; `cargo test` in
`apps/desktop/src-tauri` deckt den Desktop-Broker ab.

`npm run build` erzeugt:

- `dist/chrome/` – entpackte Chrome-Erweiterung inklusive `manifest.json`
- `dist/firefox/` – entpackte Firefox-Erweiterung inklusive `manifest.json`

Die generierten WASM-Bindings landen in `src/generated/safeky_wasm/` und sind
wie `dist/` nicht eingecheckt.

## Funktionen (erster M4-Stand)

- **Lokaler Vault:** Erstellen (Argon2id-Baseline 64 MiB, t=3, p=1; Passphrase
  mindestens 12 Zeichen), Entsperren, Sperren, Auto-Lock (15 Minuten Inaktivität
  bzw. Neustart des Hintergrunddienstes), einmalige Anzeige des Recovery-Codes.
- **Autofill mit strikter Origin-Prüfung:** Die Herkunft der aktiven Seite wird
  im Hintergrunddienst über `chrome.tabs.get` ermittelt und im Rust-Core gegen
  die gespeicherten Login-URLs geprüft (`schema + host + port`, exakte Origin;
  keine Subdomains, kein Schema-Downgrade). Die Content-Script-Injektion
  (`content.js`) erfolgt erst nach expliziter Nutzeraktion über
  `chrome.scripting` mit `activeTab`; das Content-Script reagiert nur auf
  Extension-Nachrichten und füllt sichtbare, editierbare Benutzername-/Passwort-
  und OTP-Felder.
- **TOTP:** Anzeige/Kopieren des aktuellen Codes (RFC 6238) für passende Logins;
  TOTP-Secret (Base32) kann beim Speichern eines Logins hinterlegt werden.
- **Speichern:** Login für die aktive http(s)-Seite speichern; gleiche Origin +
  Benutzername aktualisiert den Eintrag und übernimmt das alte Passwort in die
  Passwort-Historie. Zusätzlich erfasst das Content-Script (deklarativ auf
  http/https-Seiten, isolierte Welt) klassische Formular-Submits mit sichtbarem
  Passwortfeld und meldet den Kandidaten an den Hintergrunddienst. Der Kandidat
  bleibt nur im Speicher (max. 5 Minuten, tab-gebunden, gelöscht bei Navigation,
  Tab-Schließen, Sperren oder Verwerfen; nicht persistiert) und wird im Popup
  erst nach Klick auf „Login speichern“ verschlüsselt gespeichert; die
  gespeicherte URL/Origin wird dabei erneut aus dem Tab ermittelt.
- **Suche & Einträge:** Suche über Titel/Benutzername/URL/Tags; Kopieren von
  Benutzername/Passwort/TOTP nur auf expliziten Klick in der Popup-UI.
  Zwischenablage wird bei Geheimnissen best effort nach 30 s geleert.
- **Passkey-Verwaltung:** Passkeys werden im Login verschlüsselt gespeichert
  (Liste ohne Private Key, manuelles Hinzufügen als opakes Hex-Material,
  Entfernen). Firefox erfüllt damit „Passkeys speichern/verwalten“; die
  Firefox-Lücke beim Provider-Login wird sichtbar benannt.
- **Chrome-Passkey-Provider (Beta, opt-in):** In den Erweiterungseinstellungen
  kann `chrome.webAuthenticationProxy` bewusst aktiviert werden. Der Provider
  erzeugt ES256-Passkeys (`fmt: none`, COSE EC2/P-256, 32-Byte-Skalar im Vault)
  und beantwortet Assertions für exakt passende RP-ID/Origin und
  `allowCredentials`, erhöht den Sign-Counter und verifiziert Signaturen in den
  Rust-/WASM-Tests. Solange er aktiv ist, werden WebAuthn-Anfragen im Browser an
  Safeky umgeleitet (bei gesperrtem Vault/nicht passenden Credentials schlagen
  sie fehl); deshalb ist er standardmäßig aus. Die Beta setzt **kein
  User-Verification-Flag**, nur ES256 und keine Attestierung; sie ist nicht für
  den produktiven Alltag gedacht. Chrome-Manifest benötigt dafür `tabs` und
  `webAuthenticationProxy`.
- **Desktop-Brücke (Native Messaging):** `crates/safeky-bridge` stellt den
  Native-Messaging-Host `safeky-native-host` bereit; die Desktop-App startet
  einen authentifizierten lokalen Broker (Named Pipe `\\.\pipe\safeky-broker`
  unter Windows, Unix-Socket `broker.sock` mit `0600` unter macOS/Linux, Token in
  `broker.token`, kein TCP-Port). Die Popup-UI zeigt den Desktop-Status und kann
  den P2P-Sync der Desktop-App anstoßen (`status`, `sync_now`, `lock`). Der
  Broker unterstützt zusätzlich die Passkey-Methoden `passkey_status`,
  `passkeys_list`, `passkey_create` und `passkey_get` für die nativen
  OS-Provider (M6); die Extension-UI nutzt diese Delegation noch nicht. Der
  lokale Extension-Vault bleibt eigenständig und wird nicht automatisch mit dem
  Desktop-Vault zusammengeführt; Backup/Import läuft über `.safeky`-Dateien.
  Installation: `npm run install:native-host` (baut `safeky-bridge --release`,
  schreibt Host-Manifeste und registriert Chrome/Chromium/Edge/Firefox für den
  aktuellen Benutzer; Chrome-Extension-ID ist über `key` im Manifest fixiert).
- **Verschlüsseltes Backup:** Export als `.safeky`-Datei; Import/Wiederherstellen
  in leerem, gesperrtem oder bestehendem Vault (ersetzt den lokalen Container).
- **Darstellung:** Hell, Dunkel, System und Hoher Kontrast mit gemeinsamen
  semantischen Tokens; Auswahl in Popup und Optionsseite, gerätelokal gespeichert.
- **Browser-Manifeste:** Chrome mit `webAuthenticationProxy`-/`tabs`-Berechtigung
  (Mindestversion 115), Firefox mit `browser_specific_settings`; die
  Firefox-Lücke beim Passkey-Provider wird in Popup/Optionsseite sichtbar benannt.

## Sicherheits- und Entwurfsgrenzen (bewusst offen)

- **Kein externes Audit:** Der Extension-Code und der WASM-Core basieren auf der
  internen/KI-gestützten Prüfung; Restrisiken siehe
  [`docs/reviews/2026-12-19-internal-deep-review.md`](../../docs/reviews/2026-12-19-internal-deep-review.md).
- **Desktop-Brücke:** Die Brücke deckt Status, P2P-Sync-Anstoß und Sperren der
  Desktop-App ab; der Broker bietet zudem Passkey-Methoden für die nativen
  OS-Provider. Der Extension-Vault ist weiterhin ein eigener lokaler Vault;
  eine automatische Spiegelung/Delegation des Desktop-Vaults oder die
  Verwendung des Desktop-Passkey-Brokers durch die Extension-UI ist noch nicht
  ausgebaut. Die
  Installer-Integration (MSIX/NSIS/DEB) muss `safeky-native-host` und die
  Host-Manifeste noch mitliefern; das Skript ist der Entwicklerweg.
- **Passkey-Provider Beta:** Der Chrome-Provider ist ein opt-in-Gerüst für
  ES256 ohne User-Verification-Flag, ohne Attestierung/Extensions; die aktive
  Tab-Origin wird über die `tabs`-Berechtigung ermittelt und im Rust-Core gegen
  die RP-ID geprüft. Create/Get sind per Browser-E2E (Chromium/Edge) getestet;
  weitere Chrome-Versionen/Store-Review und Firefox-Provider fehlen weiterhin
  (Firefox hat keine Provider-API für fremde Websites).
- **Formular-Submit-Erfassung:** Erkannt werden klassische `submit`-Events von
  Formularen mit sichtbarem Passwortfeld; reine JavaScript-/SPA-Button-Flows
  ohne Submit-Event, Shadow-DOM-Formulare und Cross-Origin-iframes werden nicht
  erfasst. Der Kandidat hält das Passwort kurzzeitig als nicht-zeroized
  JS-String im Hintergrunddienst (bis zu 5 Minuten); das ist eine bewusste
  Beta-Grenze der Speicher-Hygiene.
- **Argon2id-Kalibrierung im WASM-Kontext:** Der WASM-Pfad nutzt die
  sichere Baseline (64 MiB, t=3, p=1); Kalibrierung/Re-Wrap und WASM-Benchmarks
  stehen aus.
- **WASM-Speicherhygiene:** WASM-Linearmemory lässt sich nicht garantiert
  nullen; das ist als Restrisiko im Threat Model geführt.
- **Store-Einreichung:** Die Store-Review-Anforderungen sind in
  [`store/STORE_REVIEW.md`](store/STORE_REVIEW.md) dokumentiert, die
  Datenschutzerklärung in [`PRIVACY.md`](PRIVACY.md) vorbereitet. Store-Konten,
  öffentliche Datenschutz-URL, Screenshots/Promo-Assets, Einreichung und
  Prüfung durch die Stores bleiben externe Schritte. Firefox-Real-Browser-
  Smoke-Tests stehen aus (die Firefox-Lücke ist in UI und Doku sichtbar).
- **Autofill-Heuristik:** Es werden nur sichtbare, editierbare Text-/Passwort-
  Felder gefüllt; Formulare mit ungewöhnlichen Feldtypen oder Shadow DOM werden
  möglicherweise nicht erkannt.

## Struktur

- `src/background.ts` – Service Worker/Event Page: WASM-Session, Storage,
  Origin-Prüfung, Autofill-/Save-/Backup-Orchestrierung, Auto-Lock.
- `src/content.ts` + `src/shared/autofill.ts` – DOM-Feldauswahl und Füllen.
- `src/popup.ts` + `public/popup.html` – Popup-UI.
- `src/options.ts` + `public/options.html` – Einstellungen/Darstellung.
- `src/shared/` – Typen, Base64, Theme-Helfer, Autofill-Heuristik.
- WebAuthn-Kern (ES256/COSE/Attestation/Assertion, RP-/Origin-Prüfung) liegt in
  `crates/safeky-wasm/src/lib.rs`; der Browser-Adapter in `src/background.ts`.
- `manifests/` – Chrome-/Firefox-Manifeste (MV3).
- `scripts/` – WASM-/Extension-Build, Tests, Kontrast-/Barrierefreiheitsprüfung,
  Native-Host-Installer.
- `tests/` – Node-Tests (`node --test`).
- `e2e/` – Browser-E2E-Tests mit `playwright-core` (Chromium/Edge/Chrome).
- `store/STORE_REVIEW.md`, `PRIVACY.md` – Store-Review-Checkliste und
  Datenschutzerklärung für die Einreichung.
