<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Import und Export (Entwurf)

- **Status:** Entwurf (M2) – P0-Formate und M2-Importlücken umgesetzt
- **Stand:** 19. Dezember 2026
- **Bezug:** [`ROADMAP.md`](ROADMAP.md), [`vault-format.md`](vault-format.md), [`../crates/safeky-import`](../crates/safeky-import/src/lib.rs), [`../crates/safeky-export`](../crates/safeky-export/src/lib.rs)

Alle Importeure laufen ausschließlich lokal. Es werden keine Inhalte an Dritte gesendet. Unverschlüsselte Exporte sind ausdrücklich nur für den Umzug in andere Passwort-Manager gedacht und müssen nach Gebrauch sicher gelöscht werden.

## 1. Implementierte Formate

| Richtung | Format | Status | Hinweise |
|---|---|---|---|
| Import | Bitwarden JSON (unverschlüsselt und passwortgeschützt verschlüsselt) | **Umgesetzt** | Passwortgeschützte Exporte werden mit PBKDF2/Argon2id + HKDF-SHA256 + AES-256-CBC/HMAC-SHA256 entschlüsselt; Account-gebundene Exporte werden klar abgelehnt |
| Import | CSV (Chrome/Edge, Firefox, LastPass, 1Password, Bitwarden, Apple Passwords, generisch) | **Umgesetzt** | Spaltenaliase; unbekannte Spalten werden ignoriert |
| Export | Bitwarden JSON | **Umgesetzt** | Klartext; Passkeys/Anhänge nicht portabel, Warnungen |
| Export | CSV (`name,url,username,password,notes,totp,folder`) | **Umgesetzt** | Nur Logins und sichere Notizen; Karten/Identitäten werden übersprungen |
| Import/Export | Safeky `.safeky` | **Umgesetzt** | Vollständiger Container inkl. Ordnern und Anhängen; Merge-Import in bestehende Vaults in Desktop und CLI-Backup |
| Import | KeePass KDBX 3.1/4 | **Umgesetzt** | Passwort und/oder Keyfile; Gruppenhierarchie, Passwort-Historie, Zeitstempel, TOTP, Custom Fields und Anhänge |
| Import | 1Password 1PUX | **Umgesetzt** | ZIP mit `export.data` und `files/`; Vaults werden zu Ordnern; Login, Passwort, Karte, Identität, Notiz und Dokument; TOTP, Passwort-Historie, Custom Fields und Anhänge; Passkeys werden übersprungen |
| Import | LastPass, Dashlane, NordPass, Enpass, RoboForm, Apple Passwords CSV | **Teilweise** | LastPass, Chrome/Edge/Firefox, 1Password, Bitwarden und Apple Passwords CSV werden über den flexiblen CSV-Importer abgedeckt; weitere Spezialformate folgen |

Die CLI bindet Import/Export über `safeky import` und `safeky export` ein:

```text
safeky import <vault.safeky> <datei> --format bitwarden-json|csv|kdbx|1pux [--keyfile <datei>]
safeky export <vault.safeky> <ziel> --format bitwarden-json|csv
```

Beim KDBX-Import wird das Passwort verdeckt abgefragt (leer lassen bei reiner Keyfile-Nutzung); `--keyfile` gibt die Keyfile an. Beim Bitwarden-JSON-Import wird das Export-Passwort nur für passwordgeschützte Exporte abgefragt (leer lassen bei unverschlüsseltem JSON). Die Desktop-UI nutzt dasselbe Passwortfeld für KDBX und verschlüsseltes Bitwarden-JSON.

## 2. Bitwarden JSON – Mapping

Der Importer akzeptiert unverschlüsselte (`"encrypted": false`) und passwordgeschützte verschlüsselte Exporte (`"encrypted": true, "passwordProtected": true`). Die Schlüsselableitung folgt dem Bitwarden-Format:

- KDF-Typ `0`: PBKDF2-HMAC-SHA256 mit dem Salt-String (Base64-Text) und `kdfIterations`.
- KDF-Typ `1`: Argon2id mit `SHA-256(salt)` als Salz, `kdfIterations`, `kdfMemory` (MiB) und `kdfParallelism`.
- Der abgeleitete 32-Byte-Schlüssel wird per HKDF-SHA256 mit `info = "enc"` und `"mac"` gestreckt.
- `data` und `encKeyValidation_DO_NOT_EDIT` sind Bitwarden-EncStrings (`2.<iv>|<ciphertext>|<mac>`, AES-256-CBC/PKCS#7, HMAC-SHA256 über IV || Ciphertext). Falsches Passwort oder manipulierte Daten schlagen über die MAC-Prüfung fehl.
- KDF-Parameter aus untrusted Dateien sind begrenzt (PBKDF2 ≤ 2 Mio. Iterationen, Argon2 16..512 MiB, 2..20 Iterationen, Parallelität 1..8, `memory * iterations` ≤ 4096).
- Account-gebundene verschlüsselte Exporte (`passwordProtected: false`) benötigen den Account-Key und werden mit klarer Meldung abgelehnt.

| Bitwarden | Safeky |
|---|---|
| `folders[].id` / `name` | `Folder` mit neuer zufälliger ID; `folderId` wird auf die neue ID abgebildet |
| Item `type: 1` + `login` | `ItemKind::Login` mit `username`, `password`, `urls[].uri`, `totp`, `passwordHistory` |
| Item `type: 2` | `ItemKind::SecureNote` (Notiz in `notes`) |
| Item `type: 3` + `card` | `ItemKind::Card` (`expMonth`/`expYear` als String oder Zahl) |
| Item `type: 4` + `identity` | `ItemKind::Identity` (Adresse, E-Mail, Telefon, Name) |
| `fields[]` (`name`, `value`, `type`) | `custom_fields`; `type == 1` wird zu `hidden: true` |
| `favorite`, `tags`, `notes`, `name` | direkte Übernahme |
| `creationDate`/`revisionDate` | ISO-8601-Zeitstempel werden als Unix-Sekunden übernommen; numerische Epochwerte werden bei Millisekunden normalisiert |
| `fido2Credentials` | **Nicht übernommen**; Warnung pro Item |
| `attachments` | Metadaten ohne Blob werden übersprungen; Warnung pro Item (Bitwarden lädt Anhangs-Blobs separat) |
| Unbekannte Item-Typen | Übersprungen mit Warnung |

`login.totp` wird als `otpauth://totp/...`-URI oder roher Base32-Secret gelesen. Unterstützt werden SHA1/SHA256/SHA512, 6–8 Ziffern und Perioden 1–3600 Sekunden; HOTP wird abgelehnt. Fehlerhafte TOTP-Werte führen zu einer Warnung, das Item wird ohne TOTP importiert.

## 3. CSV – Spaltenaliase

Die Kopfzeile wird normalisiert (Kleinschreibung, Leerzeichen/Unterstriche entfernt). Erkannt werden unter anderem:

| Zielfeld | Akzeptierte Spalten |
|---|---|
| Titel | `title`, `name`, `account` |
| URL | `url`, `urls`, `website`, `uri`, `loginurl`, `loginuri` |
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
- Die vollständige Gruppenhierarchie unterhalb der Wurzelgruppe wird als verschachtelte Ordner abgebildet (`parent_id`); die Reihenfolge wird topologisch aufgelöst.
- Das `otp`-Feld wird über denselben Parser wie bei Bitwarden gelesen (`otpauth://` oder Base32); ungültige Werte erzeugen eine Warnung.
- Weitere Felder außer `Title`, `UserName`, `Password`, `URL`, `Notes`, `otp` werden zu `custom_fields`; geschützte Felder werden als `hidden` markiert. Tags werden übernommen.
- Passwort-Historie (`history`) wird als `password_history` mit Zeitstempel übernommen; `Times::creation`/`last_modification` werden zu `created_at`/`updated_at`.
- Anhänge (`entry.attachments_named()`) werden samt Blob in `ImportResult.attachments` extrahiert und über `AttachmentRef` am Item referenziert (max. 1024 pro Item, 16 MiB pro Blob, 32 MiB gesamt pro Import).

## 3b. 1Password 1PUX

- `.1pux` ist ein ZIP-Archiv mit `export.data` und optional `files/`; der Importer liest `export.data` mit einem Größenlimit von 256 MiB und lehnt ungültige ZIPs/fehlende `export.data` ab.
- Jeder Vault wird zu einem flachen Ordner (Name aus `vaults[].attrs.name`).
- Kategorien:
  - `001` Login, `005` Password, `112` API Credential → Login (Benutzername/Passwort aus `loginFields` bzw. `details.password`).
  - `002` Credit Card → Karte, wenn Kartenfelder (Nummer, Ablauf, Inhaber, CVV) erkennbar sind; sonst sichere Notiz mit Warnung.
  - `003` Secure Note, `006` Document → sichere Notiz.
  - `004` Identity → Identität (Name, E-Mail, Telefon, Adresse).
  - Unbekannte Kategorien → sichere Notiz mit Warnung.
- `overview.title`, `overview.urls`/`url`, `overview.tags`, `details.notesPlain`, `favIndex` und `createdAt`/`updatedAt` werden übernommen.
- `details.sections[].fields[]` werden zu `custom_fields` (inkl. verborgener Werte); TOTP-Felder (`{ "totp": "otpauth://..." }` oder `otpauth://`-Strings in TOTP-Feldern) werden als TOTP übernommen. `passwordHistory` wird übernommen.
- Datei-Anhangs-Felder (`value.file`) und Dokument-Items (`details.documentAttributes`) werden über `documentId___Dateiname` aus `files/` geladen, als `ImportResult.attachments` extrahiert und am Item referenziert. Fehlende Dateien erzeugen eine Warnung; pro Datei gilt ein Limit von 16 MiB, insgesamt 32 MiB pro Import.
- SSH-Keys, Passkey-/FIDO2-Blöcke und unbekannte komplexe Werte werden übersprungen und als Warnung gemeldet.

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
- `ImportResult` enthält geparste Items, Ordner, extrahierte Anhangs-Blobs und Warnungen; das Hinzufügen zum Vault erfolgt über die vorhandenen Vault-Methoden. Die Desktop-App ordnet Quellordner unter dem Import-Ordner an und speichert die Anhangs-Blobs verschlüsselt im Vault.
- ZIP-Archive werden zusätzlich über Dateigrößen (16 MiB pro Anhang, 32 MiB gesamt) und Leselimits begrenzt; entpackte Bytes werden erst nach Größenprüfung übernommen. Importdateien sind auf 320 MiB begrenzt; KDBX-Parserfehler werden abgefangen (keine Panik bei malformed Input).

## 6. Offene Punkte

1. **KDBX:** Recycle-Bin-Behandlung, Fuzzing der Parser.
2. **1PUX:** Echte 1Password-Beispieldateien als repräsentative Fixtures, vollständige Identitäts-/Kartenfeld-Mappings, Passkey-/FIDO2-Blöcke, zusätzliche Zip-Bomb-Heuristiken über die Größenlimits hinaus.
3. **Passkey-Import/Export:** Nur wenn das Quellformat Passkeys portabel exportiert; Bitwarden-`fido2Credentials` ist derzeit nicht direkt kompatibel.
4. **Export von Anhängen/Passkeys:** Klartext-Bitwarden-JSON/CSV exportiert weiterhin keine Anhänge/Passkeys; verschlüsselte `.safeky`-Backups enthalten beides.
5. **Weitere Formate:** Dashlane, NordPass, Enpass, RoboForm, KeePass CSV, Proton Pass, Keeper; einfache CSV-Exporte werden bereits über den flexiblen Importer abgedeckt.
6. **Import-UI:** Vorschau, Duplikaterkennung und Konfliktbericht sind in der Desktop-UI vorhanden; Android/Extensions folgen mit deren Clients.
7. **CLI-Tests:** Interaktive Passphrase-/Passwort-Prompts automatisiert testbar machen (z. B. über injizierbare Reader in Tests).
