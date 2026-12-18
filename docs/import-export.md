<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Import und Export (Entwurf)

- **Status:** Entwurf (M2) – erste Formate implementiert, weitere offen
- **Stand:** 18. Dezember 2026
- **Bezug:** [`ROADMAP.md`](ROADMAP.md), [`vault-format.md`](vault-format.md), [`../crates/safeky-import`](../crates/safeky-import/src/lib.rs), [`../crates/safeky-export`](../crates/safeky-export/src/lib.rs)

Alle Importeure laufen ausschließlich lokal. Es werden keine Inhalte an Dritte gesendet. Unverschlüsselte Exporte sind ausdrücklich nur für den Umzug in andere Passwort-Manager gedacht und müssen nach Gebrauch sicher gelöscht werden.

## 1. Implementierte Formate

| Richtung | Format | Status | Hinweise |
|---|---|---|---|
| Import | Bitwarden JSON (unverschlüsselt) | **Umgesetzt** | Verschlüsselte Bitwarden-Exports werden abgelehnt |
| Import | CSV (Chrome/Edge, LastPass, 1Password CSV, generisch) | **Umgesetzt** | Spaltenaliase; unbekannte Spalten werden ignoriert |
| Export | Bitwarden JSON | **Umgesetzt** | Klartext; Passkeys/Anhänge nicht portabel, Warnungen |
| Export | CSV (`name,url,username,password,notes,totp,folder`) | **Umgesetzt** | Nur Logins und sichere Notizen; Karten/Identitäten werden übersprungen |
| Import/Export | Safeky `.safeky` | **Teilweise** | Der Vault-Container selbst ist das Backup-/Transferformat; eine Merge-Importfunktion in bestehende Vaults folgt |
| Import | KeePass KDBX 3.1/4 | **Umgesetzt** | Passwort und/oder Keyfile; Gruppen werden zu flachen Ordnern; TOTP und Custom Fields; keine Attachments |
| Import | 1Password 1PUX | **Umgesetzt** | ZIP mit `export.data`; Vaults werden zu Ordnern; Login, Passwort, Karte, Identität, Notiz; TOTP, Passwort-Historie, Custom Fields; Anhänge/Passkeys werden übersprungen |
| Import | LastPass, Dashlane, NordPass, Enpass, RoboForm, Apple Passwords CSV | **Teilweise** | LastPass und 1Password CSV werden über den flexiblen CSV-Importer abgedeckt; weitere Formate folgen |

Die CLI bindet Import/Export über `safeky import` und `safeky export` ein:

```text
safeky import <vault.safeky> <datei> --format bitwarden-json|csv|kdbx|1pux [--keyfile <datei>]
safeky export <vault.safeky> <ziel> --format bitwarden-json|csv
```

Beim KDBX-Import wird das Passwort verdeckt abgefragt (leer lassen bei reiner Keyfile-Nutzung); `--keyfile` gibt die Keyfile an.

## 2. Bitwarden JSON – Mapping

Der Importer erwartet die unverschlüsselte Bitwarden-JSON-Ausgabe (`"encrypted": false`). Encrypted-JSON-Exports werden mit einer klaren Fehlermeldung abgelehnt.

| Bitwarden | Safeky |
|---|---|
| `folders[].id` / `name` | `Folder` mit neuer zufälliger ID; `folderId` wird auf die neue ID abgebildet |
| Item `type: 1` + `login` | `ItemKind::Login` mit `username`, `password`, `urls[].uri`, `totp`, `passwordHistory` |
| Item `type: 2` | `ItemKind::SecureNote` (Notiz in `notes`) |
| Item `type: 3` + `card` | `ItemKind::Card` (`expMonth`/`expYear` als String oder Zahl) |
| Item `type: 4` + `identity` | `ItemKind::Identity` (Adresse, E-Mail, Telefon, Name) |
| `fields[]` (`name`, `value`, `type`) | `custom_fields`; `type == 1` wird zu `hidden: true` |
| `favorite`, `tags`, `notes`, `name` | direkte Übernahme |
| `creationDate`/`revisionDate` | Importzeitpunkt (`now`), da der Importer keine ISO-Zeitstempel parst |
| `fido2Credentials` | **Nicht übernommen**; Warnung pro Item |
| Unbekannte Item-Typen | Übersprungen mit Warnung |

`login.totp` wird als `otpauth://totp/...`-URI oder roher Base32-Secret gelesen. Unterstützt werden SHA1/SHA256/SHA512, 6–8 Ziffern und Perioden 1–3600 Sekunden; HOTP wird abgelehnt. Fehlerhafte TOTP-Werte führen zu einer Warnung, das Item wird ohne TOTP importiert.

## 3. CSV – Spaltenaliase

Die Kopfzeile wird normalisiert (Kleinschreibung, Leerzeichen/Unterstriche entfernt). Erkannt werden unter anderem:

| Zielfeld | Akzeptierte Spalten |
|---|---|
| Titel | `title`, `name`, `account` |
| URL | `url`, `urls`, `website`, `uri`, `loginurl` |
| Benutzername | `username`, `login`, `user`, `username1`, `loginusername` |
| Passwort | `password`, `pass`, `loginpassword` |
| Notizen | `notes`, `note`, `extra`, `comments` |
| TOTP | `totp`, `otp`, `otpauth`, `logintotp`, `onetimepassword` |
| Ordner | `folder`, `group`, `grouping`, `vault`, `category` |
| Tags | `tags`, `tag` (kommagetrennt) |

- Jede CSV-Zeile wird zu einem Login-Item; fehlt der Titel, wird URL/Benutzername als Titel verwendet.
- Ordner werden anhand des Namens zusammengeführt.
- Leere Zeilen werden übersprungen; fehlerhafte TOTP-Werte erzeugen eine Warnung.
- Fehlerhafte CSV-Zeilen werden mit Zeilennummer gemeldet und übersprungen.
- CSV ohne erkennbare Spalten für Titel/URL/Benutzername/Passwort/Notizen wird abgelehnt.

## 3a. KeePass KDBX

- Öffnen mit `keepass` (KDBX 3.1/4); Passwort und/oder Keyfile. Falsche Zugangsdaten oder beschädigte Dateien führen zu einem Fehler.
- Jeder Eintrag wird als Login importiert (`Title`, `UserName`, `Password`, `URL`, `Notes`).
- Die übergeordnete Gruppe wird – außer der Wurzelgruppe – zu einem flachen Ordner (Name der Gruppe). Eine vollständige Hierarchie wird noch nicht abgebildet.
- Das `otp`-Feld wird über denselben Parser wie bei Bitwarden gelesen (`otpauth://` oder Base32); ungültige Werte erzeugen eine Warnung.
- Weitere Felder außer `Title`, `UserName`, `Password`, `URL`, `Notes`, `otp` werden zu `custom_fields`; geschützte Felder werden als `hidden` markiert. Tags werden übernommen.
- Zeitstempel werden auf den Importzeitpunkt gesetzt; Passwort-Historie und Attachments werden noch nicht übernommen.

## 3b. 1Password 1PUX

- `.1pux` ist ein ZIP-Archiv mit `export.data`; der Importer liest ausschließlich diese Datei mit einem Größenlimit von 256 MiB und lehnt ungültige ZIPs/fehlende `export.data` ab.
- Jeder Vault wird zu einem flachen Ordner (Name aus `vaults[].attrs.name`).
- Kategorien:
  - `001` Login, `005` Password, `112` API Credential → Login (Benutzername/Passwort aus `loginFields` bzw. `details.password`).
  - `002` Credit Card → Karte, wenn Kartenfelder (Nummer, Ablauf, Inhaber, CVV) erkennbar sind; sonst sichere Notiz mit Warnung.
  - `003` Secure Note → sichere Notiz.
  - `004` Identity → Identität (Name, E-Mail, Telefon, Adresse).
  - Unbekannte Kategorien → sichere Notiz mit Warnung.
- `overview.title`, `overview.urls`/`url`, `overview.tags`, `details.notesPlain`, `favIndex` und `createdAt`/`updatedAt` werden übernommen.
- `details.sections[].fields[]` werden zu `custom_fields` (inkl. verborgener Werte); TOTP-Felder (`{ "totp": "otpauth://..." }` oder `otpauth://`-Strings in TOTP-Feldern) werden als TOTP übernommen. `passwordHistory` wird übernommen.
- Anhänge (`file`), SSH-Keys, Passkey-/FIDO2-Blöcke und unbekannte komplexe Werte werden übersprungen und als Warnung gemeldet.

## 4. Export

### Bitwarden JSON

- `encrypted: false`, `folders`, `items` mit Typ 1–4, `fields`, `tags`, `login.uris`, `passwordHistory`, `totp` als `otpauth://`-URI.
- Zeitstempel werden als ISO-8601-UTC ausgegeben (`YYYY-MM-DDTHH:MM:SSZ`).
- **Nicht exportiert:** Passkeys (`fido2Credentials` bleibt leer) und Anhänge. Für jedes betroffene Item entsteht eine Warnung.
- Der Export ist unverschlüsselt.

### CSV

- Spalten: `name,url,username,password,notes,totp,folder`.
- Exportiert Logins (erste URL, TOTP-URI) und sichere Notizen.
- Karten und Identitäten sind im generischen CSV nicht darstellbar und werden mit Warnung übersprungen; Passkeys und Anhänge ebenfalls.

### Safeky-Container

Der verschlüsselte `.safeky`-Container aus [`vault-format.md`](vault-format.md) bleibt das primäre Backup- und Transferformat. Ein Import eines `.safeky`-Containers in einen bestehenden Vault (Zusammenführen) ist noch offen.

## 5. Sicherheitsregeln

- Import- und Exportfunktionen arbeiten nur lokal; keine Netzwerkaufrufe.
- Klartext-Exporte werden in der CLI nur nach erfolgreicher Entsperrung erzeugt; die CLI gibt eine deutliche Warnung aus.
- Parser behandeln Eingaben als nicht vertrauenswürdig: JSON-/CSV-Fehler werden abgefangen, Zeilen-/Item-Fehler führen zu Warnungen statt zu Panics; Größenlimits der Modelle greifen beim `validate()`.
- Es werden keine Passwörter oder Schlüssel in Fehlermeldungen ausgegeben.
- `ImportResult` enthält nur die geparsten Items/Ordner und Warnungen; das Hinzufügen zum Vault erfolgt über die vorhandenen Vault-Methoden.

## 6. Offene Punkte

1. **KDBX:** Gruppenhierarchie (statt flacher Ordner), Passwort-Historie, Attachments, Zeitstempel, Recycle-Bin-Behandlung; Fuzzing der Parser.
2. **1PUX:** Echte 1Password-Beispieldateien als Fixtures, vollständige Identitäts-/Kartenfeld-Mappings, Anhänge über `files/`, Passkey-/FIDO2-Blöcke, Schutz vor Zip-Bombs (zusätzlich zu Größenlimits).
3. **Verschlüsselter Bitwarden-JSON-Import:** Klärung des Formats und der Schlüsselableitung; sonst klar ablehnen (aktueller Stand).
4. **Passkey-Import/Export:** Nur wenn das Quellformat Passkeys portabel exportiert; Bitwarden-`fido2Credentials` ist derzeit nicht direkt kompatibel.
5. **Anhänge:** Import/Export von Blobs und Zuordnung im Vault-Format.
6. **Zeitstempel:** ISO-8601-Parsing beim Import, damit `creationDate`/`revisionDate` und Passwort-Historie exakt erhalten bleiben.
7. **`.safeky`-Merge-Import:** Import eines verschlüsselten Backups in einen bestehenden Vault inklusive Konfliktbehandlung.
8. **Weitere Formate:** Dashlane, NordPass, Enpass, RoboForm, Apple Passwords CSV, KeePass CSV, Proton Pass, Keeper.
9. **Import-UI:** Vorschau, Duplikaterkennung und Konfliktbericht in der Desktop-/Android-UI.
10. **CLI-Tests:** Interaktive Passphrase-/Passwort-Prompts automatisiert testbar machen (z. B. über injizierbare Reader in Tests).
