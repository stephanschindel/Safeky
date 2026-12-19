<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Vault- und Item-Format v1 (intern eingefroren)

- **Status:** v1 – **intern eingefroren** am 19. Dezember 2026 ([ADR-0008](adr/0008-internal-format-freeze.md)); kein externes Audit (Restrisiko dokumentiert in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md))
- **Stand:** 19. Dezember 2026
- **Bezug:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crypto-spec.md`](crypto-spec.md), [`../crates/safeky-model`](../crates/safeky-model/src/lib.rs)

Dieses Dokument beschreibt das kanonische CBOR-Profil und die Item-Payload-Struktur aus `safeky-model` sowie den lokalen verschlüsselten Container aus `safeky-vault`. Die kryptografischen Bausteine stehen in [`crypto-spec.md`](crypto-spec.md). Die hier definierten v1-Formate (CBOR-Profil, Schemata `schema: 1`, Container-/Record-/Manifest-Formate, AADs, KDF-Kontexte, Recovery-Code) sind mit [ADR-0008](adr/0008-internal-format-freeze.md) intern eingefroren: Änderungen an Bytes, Feldern, Typen, AADs oder Labels erfordern eine neue Schema-/Format-/Suite-Version und neue Golden Vectors. Device-Signaturen und Sync-Metadaten im Container sind nicht Teil von v1 und würden ein neues Container-Format erfordern.

## 1. Kanonisches CBOR-Profil

Safeky verwendet für signierte und verschlüsselte Strukturen eine bewusst kleine, strikte Teilmenge von **RFC 8949 Core Deterministic Encoding**:

| Regel | Vorgabe |
|---|---|
| Unterstützte Typen | Ganzzahlen (Major 0/1), Byte-Strings (2), Text-Strings (3), Arrays (4), Maps (5), `false`, `true`, `null` |
| Nicht unterstützt | Tags (6), Floats, indefinite Längen, weitere Simple Values, `undefined` |
| Ganzzahlen | Immer kürzeste Form (inline 0–23, sonst 24/25/26/27 mit minimaler Breite); Wertebereich `i64` |
| Längen | Definite Längen, ebenfalls in kürzester Form |
| Map-Schlüssel | Nach ihren kanonisch kodierten Bytes **bytewise lexikografisch** sortiert (RFC 8949 § 4.2.1), nicht length-first |
| Doppelte Map-Schlüssel | Beim Kodieren und Dekodieren verboten |
| Text-Strings | Gültiges UTF-8; Kodierung als UTF-8-Bytes |
| Trailing Bytes | Beim Dekodieren verboten |
| Decoder-Limits (Default) | Maximale Tiefe 32, maximale Item-Anzahl 100.000 |
| Ganzzahl-Randfall | `u64`-Werte über `i64::MAX` werden im Modell abgelehnt; Zeitstempel/Größen werden validiert |

Der Encoder sortiert Map-Einträge unabhängig von der Eingabereihenfolge. Der Decoder prüft die Reihenfolge anhand der rohen Schlüsselbytes und lehnt nicht-kanonische Eingaben ab. Die Implementierung liegt in [`crates/safeky-model/src/cbor.rs`](../crates/safeky-model/src/cbor.rs) und ist mit RFC-8949-Beispielen getestet.

## 2. Allgemeine Modellregeln

- Alle Maps haben Text-Schlüssel. Unbekannte Schlüssel werden beim Dekodieren abgelehnt.
- Pflichtfelder müssen vorhanden sein; optionale Felder werden bei `None` **weggelassen** (nicht als `null` kodiert).
- Arrays sind immer vorhanden, auch wenn sie leer sind.
- IDs sind zufällige 16-Byte-Werte (128 Bit) und werden als CBOR-Byte-String kodiert.
- Jedes Top-Level-Objekt enthält `"schema": 1`. Unbekannte Schema-Versionen werden abgelehnt.
- Zeitstempel sind Unix-Sekunden (`u64`, innerhalb `i64::MAX`).
- Das Modell enthält keine kryptografischen Schlüssel außer den fachlichen Passkey-Private-Keys (die als Teil des verschlüsselten Payloads geschützt sind). Item-Keys, Attachment-Keys und gewrappte Schlüssel gehören in den Vault-Record.

Die Feldnamen und Typen sind in `safeky-model` definiert; Änderungen an Namen oder Typen erfordern eine Schema-Version-Erhöhung.

## 3. Item-Payload

Top-Level-Map eines Items:

| Feld | Typ | Pflicht | Bedeutung |
|---|---|---|---|
| `schema` | int | ja | `1` |
| `id` | bytes(16) | ja | Item-ID |
| `title` | text | ja | Anzeigename (darf leer sein) |
| `folder_id` | bytes(16) | nein | Ordnerzuordnung |
| `favorite` | bool | ja | Favorit |
| `notes` | text | ja | Notizen |
| `tags` | array<text> | ja | Tags (max. 256) |
| `created_at` | uint | ja | Erstellung |
| `updated_at` | uint | ja | letzte Änderung |
| `kind` | text | ja | `login`, `secure_note`, `card`, `identity` |
| `login` / `card` / `identity` | map | je nach `kind` | typ-spezifische Daten; bei `secure_note` nicht vorhanden |
| `custom_fields` | array<map> | ja | benutzerdefinierte Felder |
| `attachments` | array<map> | ja | Anhangs-Metadaten |

### 3.1 `login`

| Feld | Typ | Pflicht | Bedeutung |
|---|---|---|---|
| `username` | text | ja | Benutzername |
| `password` | text | ja | Passwort |
| `urls` | array<text> | ja | URLs (max. 100) |
| `totp` | map | nein | TOTP-Konfiguration |
| `passkeys` | array<map> | ja | Passkey-Credentials (max. 64) |
| `password_history` | array<map> | ja | frühere Passwörter (max. 10.000) |

### 3.2 `totp`

`secret` (bytes, 1–128), `algorithm` (`sha1`, `sha256`, `sha512`), `digits` (6–8), `period` (1–3600), optional `issuer`, optional `account`. Der Basis32-String aus `otpauth://`-URIs wird beim Import in rohe Secret-Bytes dekodiert.

### 3.3 `passkey`

| Feld | Typ | Pflicht | Bedeutung |
|---|---|---|---|
| `credential_id` | bytes (1–1023) | ja | WebAuthn-Credential-ID |
| `rp_id` | text (nicht leer) | ja | Relying-Party-ID |
| `user_handle` | bytes (≤ 1024) | nein | WebAuthn-User-Handle |
| `username` | text | nein | Anzeigename/Benutzername |
| `user_display_name` | text | nein | Anzeigename |
| `private_key` | bytes (1–8192) | ja | opak kodierter Private Key (z. B. COSE/PKCS#8); wird vom Passkey-Provider interpretiert |
| `algorithm` | int | ja | COSE-Algorithmus, z. B. `-7` (ES256), `-8` (EdDSA) |
| `sign_count` | uint | ja | Signaturzähler |
| `transports` | array<text> | ja | `usb`, `nfc`, `ble`, `internal`, `hybrid` |
| `aaguid` | bytes(16) | nein | Authenticator-AAGUID |
| `backup_eligible` | bool | ja | WebAuthn-BE-Flag |
| `backup_state` | bool | ja | WebAuthn-BS-Flag |
| `created_at` | uint | nein | Erstellung |

### 3.4 `card`, `identity`, `custom_fields`, `attachments`, `password_history`

- **card:** `cardholder_name`, `number`, `expiry_month` (1–12), `expiry_year` (1900–9999), `cvv`, optional `brand`.
- **identity:** `first_name`, `last_name`, `email`, `phone`, `address_line1`, optional `address_line2`, `city`, `postal_code`, `country`.
- **custom_fields:** `name` (nicht leer), `value`, `hidden` (bool).
- **attachments:** `id` (bytes 16), `name` (nicht leer), `size_bytes` (uint), optional `media_type`. Der verschlüsselte Blob und der Attachment-Key liegen außerhalb des Item-Payloads.
- **password_history:** `password`, `changed_at` (uint).

### 3.5 Ordner

`Folder`-Payload: `schema` (1), `id` (bytes 16), `name` (nicht leer), optional `parent_id` (bytes 16). Ein Ordner darf nicht sein eigener Elternordner sein; Zyklen über mehrere Ebenen werden in der Vault-Schicht geprüft.

## 4. Grenzwerte

| Feld | Limit |
|---|---|
| Textfelder (allgemein) | 1 MiB |
| Namen (Titel von Feldern, Anhängen, Ordnern, Marken) | 1.024 Bytes |
| URLs | 100 |
| Tags | 256 |
| Custom Fields | 1.024 |
| Anhänge | 1.024 |
| Passkeys pro Login | 64 |
| Passwort-Historie | 10.000 |
| TOTP-Secret | 128 Bytes |
| Passkey-Credential-ID | 1.023 Bytes |
| Passkey-Private-Key | 8.192 Bytes |
| Passkey-User-Handle | 1.024 Bytes |

## 5. Golden Vector

Minimales Secure-Note-Item (`id = 0x11 * 16`, `title = "Note"`, `notes = "hello"`, `created_at = 1`, `updated_at = 2`), kanonisch CBOR, 137 Bytes:

```text
ab6269645011111111111111111111111111111111646b696e646b7365637572655f6e6f7465647461677380656e6f7465736568656c6c6f657469746c65644e6f746566736368656d6101686661766f72697465f46a637265617465645f6174016a757064617465645f6174026b6174746163686d656e7473806d637573746f6d5f6669656c647380
```

Der Test `minimal_secure_note_golden_bytes` in [`crates/safeky-model/src/model.rs`](../crates/safeky-model/src/model.rs) friert diese Bytes ein. Eine Änderung erfordert eine Schema-Version-Erhöhung. Zusätzlich friert `folder_roundtrip_and_self_parent_rejected` die kanonische Codierung eines Ordner-Payloads mit Elternreferenz ein. Property-/Mutationsrobustheitstests liegen in [`crates/safeky-model/tests/parser_robustness.rs`](../crates/safeky-model/tests/parser_robustness.rs).

## 6. Vault-Container (`safeky-vault-v1`)

`safeky-vault` implementiert einen **einzelnen verschlüsselten Container** für lokale Nutzung und Backups (`.safeky`). Der Container ist kanonisches CBOR und hat folgende Top-Level-Map:

| Feld | Typ | Bedeutung |
|---|---|---|
| `format` | text | `"safeky-vault-v1"` |
| `suite` | text | `"SAFEKY-V1"` |
| `vault_id` | bytes(16) | zufällige Vault-ID |
| `kdf` | map | Argon2id-Parameter des Passphrase-Wraps |
| `wrapped_root_key` | bytes | AEAD-Container des mit der Passphrase-KEK gewrappten RootKeys |
| `recovery` | map | `{ "kdf": <map>, "wrapped_root_key": <bytes> }` für den Recovery-Code |
| `epoch` | uint | Schlüssel-Epoche, beginnt bei `0` |
| `wrapped_vault_key` | bytes | mit dem RootKey gewrappter VaultKey |
| `meta` | bytes | verschlüsselte Vault-Metadaten (Name, Ordnerliste) |
| `items` | array<bytes> | kanonische CBOR-Item-Records, nach Item-ID sortiert |
| `attachments` | array<bytes> | kanonische CBOR-Attachment-Records, nach Attachment-ID sortiert (Pflichtfeld) |
| `manifest` | bytes | AEAD-geschütztes Manifest mit SHA-512-Digest über den gesamten Container-Inhalt ohne `manifest` |

`kdf`-Map: `algorithm` (`"argon2id"`), `salt` (bytes 16), `m_cost_kib`, `t_cost`, `p_cost`. Beim Anlegen wird `Argon2Params::calibrated()` (64 MiB Basis, Zeitkosten 3..16, ca. 0,75 s Ziel) verwendet; Tests nutzen kleinere Parameter. Beim Parsen werden Obergrenzen erzwungen (`m_cost_kib` ≤ 524.288, `t_cost` ≤ 16, `p_cost` ≤ 8, `m_cost_kib * t_cost` ≤ 4.194.304), damit eine manipulierte Datei keine unbegrenzten KDF-Ressourcen anfordern kann.

Meta-Klartext (innerhalb von `meta`): `{ "name": text, "folders": [ <Folder-Payload>, ... ] }`. Beim Entsperren werden doppelte Ordner-IDs, fehlende Eltern und Zyklen abgelehnt.

### 6.1 Item-Record

Jeder Eintrag in `items` ist ein kanonisch kodierter Record:

| Feld | Typ | Bedeutung |
|---|---|---|
| `format` | text | `"safeky-item-v1"` |
| `vault_id` | bytes(16) | muss zur Vault-ID passen |
| `epoch` | uint | muss zur Epoche passen |
| `item_id` | bytes(16) | Item-ID |
| `wrapped_item_key` | bytes | mit dem VaultKey-Wrapping-Subkey gewrappter ItemKey |
| `payload` | bytes | mit dem ItemKey versiegelter Item-Payload (`nonce || ciphertext || tag`) |

Beim Öffnen wird der ItemKey entpackt, der Payload entschlüsselt, als striktes kanonisches CBOR dekodiert und mit `Item::from_value` validiert. Die Item-ID im Record muss mit `item.id` im entschlüsselten Payload übereinstimmen; doppelte Item-IDs werden abgelehnt.

### 6.1a Attachment-Record

Anhangs-Blobs liegen außerhalb des Item-Payloads in `attachments` als kanonisch kodierte Records:

| Feld | Typ | Bedeutung |
|---|---|---|
| `format` | text | `"safeky-attachment-v1"` |
| `vault_id` | bytes(16) | muss zur Vault-ID passen |
| `epoch` | uint | muss zur Epoche passen |
| `attachment_id` | bytes(16) | Attachment-ID |
| `wrapped_attachment_key` | bytes | mit dem VaultKey-Wrapping-Subkey gewrappter AttachmentKey |
| `payload` | bytes | mit dem AttachmentKey versiegelter Blob (`nonce || ciphertext || tag`) |

Jeder Anhang erhält bei jedem `seal()` einen frischen zufälligen AttachmentKey; der Blob wird mit XChaCha20-Poly1305 und `purpose="attachment-payload"` versiegelt. `UnlockedVault::attachment`/`put_attachment`/`remove_attachment` verwalten die entschlüsselten Blobs im Speicher. Importeure liefern extrahierte Blobs in `ImportResult.attachments`; die Desktop-App speichert sie im Vault und im Sync-Store.

### 6.1c Manifest

`manifest` ist ein mit `HKDF(VaultKey, purpose="vault-manifest")` und XChaCha20-Poly1305 versiegelter CBOR-Map `{ "format": "safeky-manifest-v1", "digest": bytes(64) }`. Der Digest ist `SHA-512("safeky/v1/vault-manifest-digest" || cbor({format, suite, vault_id, kdf, wrapped_root_key, recovery, epoch, wrapped_vault_key, meta, items, attachments}))`. Beim Entsperren wird das Manifest vor den übrigen Records geprüft; jede nachträgliche Änderung, Löschung oder Ergänzung von Records, `meta`, `attachments` oder Header-Feldern lässt die Prüfung fehlschlagen. Die AAD des Manifests ist `{format="safeky-manifest-v1", purpose="vault-manifest", vault_id, epoch}`. Container ohne `manifest` oder ohne `attachments` werden abgelehnt (Formatstand nach interne Review-Fixes; Alpha-Container davor müssen neu erzeugt werden).

### 6.1b Golden Vectors und Parser-Robustheit

Die Tests `container_record_and_aad_golden_vectors` und `container_parser_is_canonical_and_never_panics_on_mutations` in [`crates/safeky-vault/src/vault.rs`](../crates/safeky-vault/src/vault.rs) frieren kanonische Bytes für `VaultFile`-Container, Item-/Attachment-Records, Meta-Klartext und die AAD-Maps ein und prüfen, dass akzeptierte Mutationen kanonisch bleiben. In [`crates/safeky-p2p/src/tests.rs`](../crates/safeky-p2p/src/tests.rs) friert `item_doc_and_folder_fields_golden_vectors` die ItemDoc-/Ordner-Feldcodierung ein; `sync_parsers_stay_canonical_and_never_panic_on_mutations` mutiert ItemDocs, Bundles und Pairing-Angebote deterministisch. Die Importer haben entsprechende Mutations-/Truncation-Tests für JSON, CSV, KDBX und 1PUX.

### 6.2 Verschlüsselung und AAD

Alle AEAD-Operationen nutzen XChaCha20-Poly1305 mit zufälliger 24-Byte-Nonce. Die AAD ist jeweils ein kanonisch kodiertes CBOR-Map-Fragment:

| Zweck | AAD-Felder |
|---|---|
| `wrap-root` | `format="safeky-vault-v1"`, `purpose`, `suite="SAFEKY-V1"`, `vault_id`, `kdf` |
| `wrap-root-recovery` | wie oben, aber `kdf` = Recovery-KDF |
| `wrap-vault` | `format="safeky-vault-v1"`, `purpose="wrap-vault"`, `suite`, `vault_id`, `epoch` |
| `vault-meta` | `format="safeky-meta-v1"`, `purpose="vault-meta"`, `vault_id`, `epoch` |
| `wrap-item` | `format="safeky-item-v1"`, `purpose="wrap-item"`, `vault_id`, `epoch`, `item_id` |
| `item-payload` | `format="safeky-item-v1"`, `purpose="item-payload"`, `vault_id`, `epoch`, `item_id` |
| `wrap-attachment` | `format="safeky-attachment-v1"`, `purpose="wrap-attachment"`, `vault_id`, `epoch`, `attachment_id` |
| `attachment-payload` | `format="safeky-attachment-v1"`, `purpose="attachment-payload"`, `vault_id`, `epoch`, `attachment_id` |
| `vault-manifest` | `format="safeky-manifest-v1"`, `purpose="vault-manifest"`, `vault_id`, `epoch` |

Schlüsselableitung (alle HKDF-SHA-512 über `safeky_crypto::kdf::derive_subkey`, Domain `"safeky/v1/<purpose>|" || context`):

1. `KEK = Argon2id(passphrase, kdf.salt, kdf.params)`.
2. `wrap-root`-Key = HKDF(KEK, Kontext `vault_id`); damit wird der zufällige RootKey gewrappt.
3. Recovery: `recovery_KEK = Argon2id(recovery_secret, recovery_kdf.salt, recovery_kdf.params)`; `wrap-root-recovery`-Key = HKDF(recovery_KEK, Kontext `vault_id`).
4. `wrap-vault`-Key = HKDF(RootKey, Kontext `vault_id || epoch_be(8)`); damit wird der zufällige VaultKey gewrappt.
5. `vault-meta`-Key, `wrap-item`-Key und `wrap-attachment`-Key = HKDF(VaultKey, Kontext `vault_id || epoch_be(8)`) mit getrennten Zwecken. ItemKeys und AttachmentKeys werden zufällig pro Record erzeugt; Payloads/Blobs werden direkt mit dem jeweiligen Record-Key versiegelt.

Der RootKey und der Recovery-Wrap bleiben bei einem normalen `seal()` unverändert. Jedes `seal()` erzeugt frische Nonces, frische Item-/Attachment-Keys und wrappt den VaultKey neu; dadurch werden alle Recorde neu verschlüsselt. `change_passphrase` erzeugt ein neues Salt und neue Argon2id-Parameter und wrappt nur den RootKey neu; der Recovery-Code bleibt gültig.

**Noch nicht enthalten:** Device-Signaturen, Sync-Metadaten (Version Vectors) und Gerätewiderruf/Epochenrotation im Container. Anhangs-Blobs und das authentisierte Vollständigkeits-Manifest sind seit den Review-Fixes enthalten. Der Container ist das lokale/Backup-Format, nicht das finale Multi-Device-Sync-Format.

## 7. Recovery-Code

- 32 zufällige Bytes Secret + 2 Bytes Prüfsumme (`SHA-512("safeky/v1/recovery-checksum" || secret)[0..2]`).
- Darstellung als 17 Gruppen à 4 Hex-Zeichen (Großbuchstaben), getrennt durch `-`: 68 Hex-Zeichen mit 16 Trennzeichen.
- Beim Parsen werden Trennzeichen und Whitespace ignoriert; Hex-Ziffern dürfen klein oder groß sein. Falsche Länge, Nicht-Hex-Zeichen oder falsche Prüfsumme werden abgelehnt.
- Der Code wird nicht im Container gespeichert; gespeichert wird nur der mit einem aus dem Code abgeleiteten Schlüssel gewrappte RootKey.

## 8. Lokale Nutzung (M1-CLI)

`safeky-cli` (Binary `safeky`) ist ein Entwicklungswerkzeug für den lokalen Container:

```text
safeky init <vault.safeky> [--name <name>]
safeky add-login <vault.safeky> --title <titel> --username <name> [--url <url>] [--notes <text>]
safeky add-note <vault.safeky> --title <titel> [--notes <text>]
safeky list <vault.safeky>
safeky show <vault.safeky> <item-id>
safeky delete <vault.safeky> <item-id>
safeky reset-passphrase <vault.safeky>
```

Passphrasen und das Login-Passwort werden verdeckt über `rpassword` abgefragt. `init` zeigt den Recovery-Code einmalig an. `reset-passphrase` entsperrt mit dem Recovery-Code und setzt eine neue Passphrase.

## 9. Offene Punkte

1. **Schema-Evolution:** Regeln für additive Felder in v1.x (beispielsweise optionale Felder mit Default) versus Pflicht-Bump auf `schema: 2`.
2. **Vault-Metadaten:** Mehrere Vaults; Ordner-Metadaten werden über den Sync-Kern als kausale Dokumente synchronisiert (Desktop), Konfliktbehandlung in der UI ist basisch (Konflikte werden erkannt, aber noch nicht als eigener Konfliktdialog aufgelöst).
3. **Attachment-Sync-Optimierung:** Blobs werden aktuell vollständig in jedem Sync-Bundle übertragen; Chunking/Delta und Tombstones für gelöschte Blobs sind offen.
4. **Passkey-Key-Format:** Festlegung, ob `private_key` COSE-Key (CBOR) oder ein anderes Format enthält; providerspezifische Konvertierung.
5. **Redigierte Debug-Ausgaben:** Modelltypen redigieren Geheimnisse in `Debug`; Review aller neuen Typen bei Erweiterungen erforderlich.
6. **Größere Ganzzahlen:** Falls `u64`-Werte über `i64::MAX` nötig werden, muss das CBOR-Profil erweitert und versioniert werden.
7. **Persistenz:** Der Single-File-Container wird beim Speichern komplett neu verschlüsselt. Für große Vaults und Sync folgt ein inkrementeller Record-Store (SQLite) mit Item-Historie und Auto-Lock.
8. **Format-Freeze:** Golden Vectors für Container-, Attachment- und Sync-Records sowie deterministische Mutations-/Property-Tests und KATs (NIST ACVP FIPS 203/204 u. a.) sind vorhanden; die interne Tiefenprüfung ist erfolgt, ein externes Audit wurde bewusst nicht beauftragt (Restrisiko dokumentiert in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md)). Der interne Format-Freeze für v1 wurde am 19. Dezember 2026 mit [ADR-0008](adr/0008-internal-format-freeze.md) erklärt: Änderungen an den oben beschriebenen Bytes/Feldern/AADs/Labels sind nur über eine neue Version zulässig; die übrigen offenen Punkte 1–7 sind Erweiterungen außerhalb des eingefrorenen v1-Formats.
