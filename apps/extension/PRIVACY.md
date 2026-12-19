<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Browser-Extension – Datenschutzerklärung (Entwurf für Store-Einreichung)

Stand: 19. Dezember 2026

## Kurzfassung

Die Safeky-Erweiterung ist ein **lokaler** Passwortmanager. Sie erhebt, verkauft,
teilt oder überträgt **keine** personenbezogenen Daten, Zugangsdaten, Nutzungsdaten
oder Telemetrie an den Entwickler oder an Dritte. Es gibt keinen Safeky-Server,
kein Benutzerkonto, keine Analytics und keine Werbung.

## Welche Daten verarbeitet die Erweiterung?

- **Verschlüsselter Vault:** Der mit der Master-Passphrase verschlüsselte
  `.safeky`-Container wird ausschließlich lokal im Browser-Profil
  (`chrome.storage.local`) gespeichert. Die Master-Passphrase wird nicht
  gespeichert.
- **Entsperrte Sitzung:** Entschlüsselte Einträge und Schlüssel werden nur im
  Speicher des Erweiterungs-Hintergrunddienstes gehalten, bis der Vault gesperrt
  wird, der Browser den Hintergrunddienst beendet oder das Auto-Lock (15 Minuten)
  greift.
- **Autofill/Formular-Erfassung:** Auf `http`-/`https`-Seiten liest das
  Content-Script nur die für Autofill/Login-Speicherung nötigen Felder
  (Benutzername, Passwort, OTP) und die aktive Tab-URL. Formular-Kandidaten
  bleiben maximal 5 Minuten im Speicher des Hintergrunddienstes und werden nicht
  persistiert oder übertragen.
- **Optionale Desktop-Brücke:** Nur wenn die Safeky-Desktop-App läuft und der
  Native-Messaging-Host installiert ist, kann die Erweiterung Status und
  Sync-Befehle über einen authentifizierten lokalen Named Pipe/Unix-Socket an die
  Desktop-App senden. Es werden keine Daten an das Internet übertragen.
- **Berechtigungen:** `activeTab`, `tabs` (Tab-URL/Origin für Autofill,
  Formular-Erfassung und RP-Prüfung), `storage` (verschlüsselter Vault,
  Einstellungen), `scripting`/deklaratives Content-Script (Autofill), 
  `clipboardWrite` (explizites Kopieren), `webAuthenticationProxy` (opt-in
  Chrome-Passkey-Provider-Beta), `nativeMessaging` (optionale Desktop-Brücke).

## Keine Datenweitergabe

Es werden keine Daten an Dritte weitergegeben, verkauft oder für andere Zwecke
als die Bereitstellung des lokalen Passwortmanagers verwendet. Es werden keine
Daten zur Bestimmung der Kreditwürdigkeit oder für Werbung verarbeitet.

## Änderungen und Kontakt

Änderungen an dieser Erklärung werden mit der Erweiterungsversion dokumentiert.
Sicherheitsmeldungen bitte gemäß [`SECURITY.md`](../../SECURITY.md) einreichen.
