<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Kryptografie-Spezifikation (Suite SAFEKY-V1, intern eingefroren)

- **Status:** v0.2 / Suite `SAFEKY-V1` – **intern eingefroren** am 19. Dezember 2026 ([ADR-0008](adr/0008-internal-format-freeze.md)); an Implementierung angeglichen; interne Tiefenprüfung vom 19. Dezember 2026 dokumentiert ([`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md)); externes Audit bewusst nicht beauftragt, Restrisiko akzeptiert
- **Stand:** 19. Dezember 2026
- **Bezug:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`sync-protocol.md`](sync-protocol.md), [`threat-model.md`](threat-model.md)

Dieses Dokument beschreibt den kryptografischen Aufbau von Safeky. Die Suite `SAFEKY-V1` – Kombiner für Hybrid-KEM und Hybrid-Signaturen, Domain-Labels/Transkripte, AEAD, Argon2id-Parameterregeln, HKDF-Kontexte und die damit verbundenen CBOR-/Wire-Formate – ist implementiert und mit Known-Answer-Tests (u. a. NIST-ACVP-Vektoren für FIPS 203/204) hinterlegt. Auf Wunsch des Projekteigentümers wurde kein unabhängiges externes Audit beauftragt; die Prüfung erfolgt intern/KI-gestützt, die verbleibenden Risiken sind in der Tiefenprüfung dokumentiert und bewusst akzeptiert. Mit [ADR-0008](adr/0008-internal-format-freeze.md) sind die v1-Konstruktionen und -Formate intern eingefroren; Änderungen an Bytes, Labels, AADs, Transkripten oder Parametergrenzen erfordern eine neue Suite-/Formatversion. Es wird keine eigene Primitive erfunden; die eigenen Kombiner sind konservativ spezifiziert und getestet.

## 1. Konventionen

- `||` bezeichnet Konkatenation; Längenfelder sind 4-Byte-Unsigned-Big-Endian, sofern nicht anders angegeben.
- Zeichenketten sind UTF-8. Schlüssel und Nonces sind Byte-Strings fester Länge.
- Verschlüsselte und signierte Strukturen werden mit **deterministischem CBOR** (RFC 8949, Core Deterministic Encoding) serialisiert. Die exakte Kodierung (Schlüsselreihenfolge, Integer-Darstellung, Ablehnung nicht-kanonischer Eingaben) wird in einer eigenen ADR und in Testvektoren festgehalten.
- Zufall stammt ausschließlich aus dem CSPRNG des Betriebssystems (`getrandom` bzw. plattformspezifischer sicherer RNG). Kein `rand::thread_rng()` für langlebige Schlüssel oder Nonces.
- Alle Schlüssel und Klartextpuffer werden nach Möglichkeit zügig genullt (`zeroize`); in WASM und auf Android gelten zusätzlich die dortigen Speichergrenzen.
- Der Formatversion und Suite-ID kommt Schutz gegen Downgrades zu: Unbekannte oder nicht mehr erlaubte Suiten werden abgelehnt, niemals still auf eine schwächere Suite zurückgestuft.

## 2. Suite `SAFEKY-V1`

| Zweck | Algorithmus | Parameter / Hinweise |
|---|---|---|
| Passwort-KDF | Argon2id | Baseline: Speicher 64 MiB, Iterationen 3, Parallelität 1; Kalibrierung auf Low-End-Geräten; Parameter werden im Vault-Header gespeichert |
| AEAD | XChaCha20-Poly1305 | 256-Bit-Schlüssel, 192-Bit-Nonce, 128-Bit-Tag |
| Schlüsselableitung | HKDF-SHA-512 | Getrennte `info`-Kontexte pro Zweck |
| Hash / Transcript | SHA-512 | Für Transkripte, Digests; keine Passwort-Hashes |
| Hybrid-KEM | X25519 + ML-KEM-768 (FIPS 203) | Kombination über HKDF mit Domain Separation (siehe § 5) |
| Hybrid-Signatur | Ed25519 + ML-DSA-65 (FIPS 204) | Beide Signaturen erforderlich (siehe § 6) |
| Geräte-ID | SHA-512 über gebundene öffentliche Schlüssel, gekürzt auf 128 Bit | Keine sprechenden IDs |

Argon2id-Parameter:

- Beim Anlegen eines Vaults und bei Passphrase-Änderung wird auf dem jeweiligen Gerät kalibriert (`Argon2Params::calibrated()`: 64 MiB Basis, Zeitkosten so gewählt, dass ein Lauf ca. 0,75 s dauert, begrenzt auf t=3..16).
- Untergrenze für neue Vaults: 64 MiB Speicher, 3 Iterationen, 1 Lane. Höhere Werte sind zulässig; beim Entsperren im Desktop werden Vaults mit schwächeren Parametern transparent neu gewrappt.
- Die Parameter werden im Klartext-Header des Vaults gespeichert (sie sind kein Geheimnis), die Ableitung wird aber erst nach vollständiger Validierung des Headers ausgeführt. Defensive Grenzen für untrusted Header: `m_cost_kib` ≤ 512 MiB, `t_cost` ≤ 16, `p_cost` ≤ 8 und `m_cost_kib * t_cost` ≤ 4.194.304. Import-KDFs für Bitwarden sind analog begrenzt (PBKDF2 ≤ 2 Mio., Argon2id ≤ 512 MiB, 2..20 Iterationen, Parallelität ≤ 8, `memory * iterations` ≤ 4096).

## 3. Schlüsselhierarchie

```text
Master-Passphrase (gerätelokal)
        │  Argon2id(salt, m, t, p)
        ▼
      KEK (32 B, gerätelokal)
        │  Wrap/Unwrap
        ▼
     RootKey (32 B, vaultweit) ◄──── Recovery-Code (wrappt RootKey)
        │  HKDF + Wrap/Unwrap
        ▼
    VaultKey[epoch] (32 B)
        ├── Wrap/Unwrap ──► ItemKey[i] (32 B, pro Item) ──► AEAD(Item-Payload)
        └── Wrap/Unwrap ──► AttachmentKey[j] (32 B, pro Anhang) ──► AEAD(Blob)

Geräteidentität (nicht vom Vault-Key abgeleitet):
  - DeviceSigKey: Ed25519 + ML-DSA-65      (Signaturen)
  - DeviceKemKey: X25519 + ML-KEM-768      (Pairing / Key Transfer)
```

Eigenschaften:

- Jedes Gerät hat eine eigene **KEK** mit eigenem Salt und eigenen Argon2id-Parametern. Die Master-Passphrase ist ein lokaler Entsperrfaktor, kein Konto-Passwort. Sie kann auf mehreren Geräten identisch sein, muss aber nicht.
- Der **RootKey** ist der vaultweite Vertrauensanker. Jedes gepaarte Gerät besitzt eine mit seiner KEK oder einem optionalen OS-gebundenen Schlüssel gewrappte Kopie.
- Der **VaultKey[epoch]** ist der Schlüssel für die Datenverschlüsselung der aktuellen Epoche. Er wird mit dem RootKey gewrappt.
- **ItemKeys und AttachmentKeys** sind zufällig und werden mit dem VaultKey gewrappt. Dadurch können einzelne Items/Anhänge neu verschlüsselt werden, ohne alles anzufassen; bei einer vollständigen Widerrufsrotation werden dennoch alle Schlüssel und Inhalte erneuert (siehe § 9).
- Der **Recovery-Code** ist ein zufälliger 256-Bit-Wert, der den RootKey wrappt. Er wird als 17 Gruppen à 4 Hex-Zeichen mit 2-Byte-SHA-512-Prüfsumme kodiert (32 Byte Secret + 2 Byte Checksumme); Details in [`vault-format.md`](vault-format.md) § 7. Für das Wrappen wird der Code zusätzlich mit Argon2id (eigenes Salt) gestreckt. Der Recovery-Code ersetzt weder Backup noch Master-Passphrase, sondern ist ein zusätzlicher Entsperrweg.

## 4. Wrap/Unwrap und AEAD

### 4.1 Verschlüsseln

```text
AEAD_Encrypt(key, plaintext, aad):
    nonce = random_bytes(24)
    ct, tag = XChaCha20-Poly1305(key, nonce, plaintext, aad)
    return (nonce, ct, tag)
```

- Nonces sind 24 Byte lang und werden für jede Verschlüsselung mit demselben Schlüssel zufällig gewählt. Die Kollisionswahrscheinlichkeit ist bei 192 Bit vernachlässigbar; es gibt keine deterministischen Nonces.
- Jede Verschlüsselung hat einen eindeutigen Kontext in der AAD. Die AAD wird als deterministisches CBOR einer festen Map je Zweck gebildet; die verbindlichen Feldmengen stehen in [`vault-format.md`](vault-format.md) §6.2 (Vault: `format`, `purpose`, `vault_id`, `epoch` und `item_id`/`attachment_id`; Sync-Records: Header-Format + `vault_id`, `epoch`, Record-ID sowie signierte CBOR-Map mit `sender`/`sealed`).
- Schlüssel-Wrapping nutzt dasselbe AEAD mit einem eigenen Kontext (`purpose = "wrap-root" | "wrap-vault" | "wrap-item" | "wrap-attachment" | "wrap-recovery"`).

### 4.2 Schlüsselableitung

Für unterschiedliche Zwecke werden getrennte Schlüssel abgeleitet:

```text
HKDF-SHA-512(ikm, salt, info, length=32)
  info = "safeky/v1/" || purpose || "|" || context
```

Beispiele für Zwecke: `wrap-root`, `wrap-vault`, `wrap-item`, `wrap-attachment`, `sync-digest`, `pairing-sas`, `device-auth`. Kein Schlüssel wird für zwei Zwecke verwendet.

### 4.3 Record-Envelope (v1, intern eingefroren; verbindliche Feldmengen siehe `vault-format.md`)

Ein verschlüsselter Item-Record besteht aus:

| Feld | Inhalt |
|---|---|
| `format` | `"safeky-record-v1"` |
| `suite` | `"SAFEKY-V1"` |
| `vault_id`, `item_id` | zufällige 128-Bit-IDs |
| `record_type` | `item`, `tombstone`, `vault-meta`, `device-list` |
| `epoch` | Epoche des VaultKeys |
| `causal` | kausale Metadaten für Sync (Version Vectors/Dots, nicht-geheim) |
| `state_digest` | keyed Hash über den kanonischen Klartextzustand (Sync-Vergleich) |
| `wrapped_item_key` | mit VaultKey gewrappter ItemKey |
| `nonce`, `ciphertext`, `tag` | AEAD des kanonischen Item-Payloads |
| `device_id`, `signature` | Urheber und hybride Signatur über den kanonischen Header + Ciphertext |

Der Payload ist ein CBOR-Map mit dem fachlichen Item-Inhalt (Name, Felder, Notizen, TOTP, Passkeys, Anhänge-Metadaten, Historie, Konfliktwerte). Die exakte Schemadefinition folgt in `vault-format.md` (M1).

## 5. Hybrid-KEM (SAFEKY-V1, intern eingefroren)

Ziel: Schlüsselaustausch, der sowohl gegen klassische als auch gegen quantencomputergestützte Angreifer schützt. Beide Komponenten müssen erfolgreich sein.

**Empfänger-Schlüssel:** `pk = (pk_X, pk_M)` mit X25519- und ML-KEM-768-Public-Key. Der private Schlüssel enthält beide geheimen Schlüssel.

**Encapsulation durch den Sender:**

1. Sender erzeugt ephemeres X25519-Schlüsselpaar `(esk, epk)` und berechnet `ss_X = X25519(esk, pk_X)`. Ergebnis muss ungleich 0 sein.
2. Sender encapsuliert an `pk_M`: `(ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)`.
3. `transcript = "safeky/v1/kem" || lp(pk_X) || lp(pk_M) || lp(epk) || lp(ct_M) || lp(context)`; `lp(x)` ist die längenvarianten-präfixierte Kodierung.
4. `shared = HKDF-SHA-512(ikm = ss_X || ss_M, salt = SHA-512(transcript), info = "safeky/v1/kem/shared" || context, length = 32)`.
5. KEM-Chiffrat ist `(epk, ct_M)`.

**Decapsulation:** Der Empfänger rekonstruiert das Transkript aus seinem öffentlichen Schlüssel, `epk`, `ct_M` und dem Kontext, berechnet `ss_X = X25519(sk_X, epk)` (nicht-kontributorische Ergebnisse werden abgelehnt) und `ss_M = ML-KEM-768.Decaps(sk_M, ct_M)`. Die verwendete `ml-kem`-Implementierung nutzt die standardisierte implizite Rejection (ein ungültiges Chiffrat liefert einen pseudozufälligen Shared Key statt eines Fehlerwerts); ein solcher Fehler schlägt spätestens bei der AEAD-Authentifizierung des Empfängers fehl und wird nicht als Orakel unterschieden.

**Wichtig:**

- Die Konstruktion ist nicht bytegleich zu X-Wing (SHA3-256-basierter Kombiner), folgt aber denselben konservativen Prinzipien: beide Shared Secrets im IKM, beide Public Keys/Ephemeral-Key/Chiffrat/Kontext längenpräfixiert im Transkript, kein Fallback, Low-Order-X25519 wird abgelehnt, ML-KEM-implizite Rejection schlägt spätestens bei der AEAD-Prüfung fehl. Einordnung und Restrisiken: [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md) § 2. Auf ein unabhängiges externes Audit wurde bewusst verzichtet.
- Der Kontext muss Zweck, Vault-ID, Geräte-IDs und Transkript-Nonce enthalten, damit Chiffrate nicht zwischen Rollen oder Sitzungen wiederverwendet werden können.
- Die längsten public Keys und Ciphertexte sind in den Limits der Parser zu berücksichtigen.
- Nachweise: NIST-ACVP-KATs (ML-KEM-keyGen/encapDecap FIPS 203, ML-KEM-768), RFC-7748-X25519-KAT, unabhängig berechneter HKDF-Kombiner-Referenzwert, Negative Tests für Low-Order-X25519 und ungültige ML-KEM-Public-Keys.

## 6. Hybrid-Signatur (SAFEKY-V1, intern eingefroren)

**Schlüsselerzeugung:** unabhängig Ed25519- und ML-DSA-65-Schlüsselpaar erzeugen. Öffentlicher Schlüssel: `pk = (pk_Ed, pk_MLDSA)`. Die beiden Schlüssel werden nicht aus demselben Seed abgeleitet.

**Signieren von `message` mit Kontext `context`:**

```text
M = "safeky/v1/sig" || lp(context) || lp(message)
sig = Ed25519.Sign(sk_Ed, M) || ML-DSA-65.Sign(sk_MLDSA, M)
```

**Verifizieren:** Beide Signaturen über dasselbe `M` müssen gültig sein. Schlägt eine fehl, ist die Signatur ungültig. Es gibt keinen Fallback auf nur ein Verfahren.

- `context` bindet Zweck und Kontext, z. B. `device-list`, `sync-record`, `snapshot`, `pairing-confirm`.
- Bei der Verifikation müssen die zum `device_id` gehörenden öffentlichen Schlüssel verwendet werden; die Bindung von `device_id` an `(pk_sig, pk_kem)` wird in der Geräteliste signiert und bei der Paarung geprüft.
- Die exakte Kodierung von `message` (kanonisches CBOR) und die Reihenfolge der Schlüssel werden in M1 festgelegt.
- **Design-Hinweis (Tiefenprüfung):** Die signierte Nachricht enthält nicht die Public Keys selbst (anders als manche Composite-Signature-Entwürfe). Im Safeky-Protokoll ist `HybridVerifyingKey` jedoch stets Teil der `DevicePublicIdentity`, deren `device_id` beide Schlüssel bindet (`SHA-512("safeky/v1/device-id" || pk_sig || pk_kem)`) und die über die signierte Geräteliste bzw. Pairing-Angebote verifiziert wird; gesplicete Komponenten werden abgelehnt (Test). Für künftige Suiten, die Hybrid-Verifying-Keys aus ungebundenen Quellen akzeptieren, sollten die Public Keys in die signierte Nachricht aufgenommen werden.
- Nachweise: RFC-8032-Ed25519-KAT, NIST-ACVP-KATs (ML-DSA-keyGen/sigGen FIPS 204, ML-DSA-65, deterministisch external/pure mit Kontext), Domain-Separation-/Ambiguitäts- und Komponenten-Mischungstests.

## 7. Geräteidentität und Paarung

- **DeviceSigKey** (Ed25519 + ML-DSA-65) und **DeviceKemKey** (X25519 + ML-KEM-768) werden bei der Ersteinrichtung auf dem Gerät erzeugt und lokal geschützt gespeichert.
- `device_id = SHA-512("safeky/v1/device-id" || canonical(pk_sig) || canonical(pk_kem))[0..16]`.
- **Pairing-Kanal:** Ein neues Gerät und ein entsperrtes Bestandsgerät führen einen authentifizierten hybriden Schlüsselaustausch durch. Beide Geräte tauschen zuerst Commitments über ihre Angebote aus und offenbaren die Angebote erst danach (Commitment-Reveal verhindert SAS-Grinding). Der SAS wird aus dem Transkript-Hash beider Angebote abgeleitet.
- Nach bestätigtem SAS transferiert das Bestandsgerät RootKey **und** VaultKey (sowie Epoche und signierte Geräteliste) mit hybridem KEM gebunden an das Pairing-Transkript und den Listen-Digest; ein anschließender Sync liefert Items, Ordner und Anhänge nach. Der Joiner pinnt das erwartete Inviter-Angebot aus der signierten Einladung und prüft sowohl die Offer-Reveal-Antwort als auch das Pairing-Bundle dagegen.
- Das neue Gerät wählt seine lokale Master-Passphrase, leitet seine KEK ab und wrappt den empfangenen RootKey damit. Es gibt keinen gemeinsamen „Account-Schlüssel“, der vom Server abhängt.
- Das Bestandsgerät signiert die Aufnahme des neuen Geräts in die Geräteliste. Weitere Geräte übernehmen die Änderung nach Signaturprüfung.

## 8. Sync-Digest (geplant)

Für den Vergleich von Item-Zuständen ohne Übertragung des vollständigen Records ist ein keyed Digest vorgesehen; im aktuellen M3-Stand werden stattdessen vollständige, signierte und verschlüsselte Bundles ausgetauscht (siehe [`sync-protocol.md`](sync-protocol.md) §9/§10):

```text
sync_mac_key = HKDF(VaultKey, salt = vault_id || epoch, info = "safeky/v1/sync-digest")
state_digest  = HMAC-SHA-512(sync_mac_key, canonical_plaintext_state)
```

Der Digest deckt den kanonischen Klartextzustand inklusive kausaler Metadaten ab. Er ist deterministisch und erlaubt gepaarten Geräten den Vergleich, ohne Klartext zu übertragen. Ein Angreifer ohne VaultKey kann den Digest nicht sinnvoll interpretieren.

## 9. Schlüssel-Lebenszyklus

### 9.1 Vault anlegen

1. Master-Passphrase wählen; lokales Salt und Argon2id-Parameter erzeugen; KEK ableiten.
2. RootKey und VaultKey[0] zufällig erzeugen.
3. RootKey mit KEK wrappen; VaultKey mit RootKey wrappen.
4. Recovery-Code zufällig erzeugen und RootKey damit wrappen; dem Nutzer sicher anzeigen und niemals automatisch online speichern.
5. Gerät in die Geräteliste aufnehmen; Geräteliste signieren.

### 9.2 Master-Passphrase ändern

1. Aktuelles RootKey mit alter KEK entsperren (oder Recovery-Code verwenden).
2. Neues Salt und neue Argon2id-Parameter erzeugen; neue KEK ableiten.
3. RootKey mit neuer KEK neu wrappen; alten Wrap verwerfen.
4. Keine Neuverschlüsselung der Items. Die Änderung ist gerätelokal.

### 9.3 Neues Gerät paaren

1. Neue Geräteschlüssel erzeugen; Pairing-Kanal mit hybridem KEM und SAS aufbauen.
2. Bestandsgerät wrappt RootKey hybrid an das neue Gerät; das neue Gerät wrappt ihn unter seiner eigenen KEK.
3. Geräteliste um das neue Gerät ergänzen, signieren und synchronisieren.
4. Neues Gerät erhält per Sync den aktuellen Vault-Zustand (verschlüsselte Records und Anhänge).

### 9.4 Gerät widerrufen

1. Ein entsperrtes, vertrauenswürdiges Gerät entfernt das Zielgerät aus der Geräteliste und signiert die Änderung.
2. Neue zufällige Werte für **RootKey**, **VaultKey** (Epoche +1), **alle ItemKeys** und **alle AttachmentKeys** erzeugen.
3. Alle Items und Anhänge neu verschlüsseln; neue Item-/Attachment-Keys mit dem neuen VaultKey wrappen; neuen VaultKey mit neuem RootKey wrappen.
4. Neuen RootKey für alle verbleibenden Geräte per hybridem KEM wrappen und beim nächsten Sync übertragen; Recovery-Code neu wrappen.
5. Geräteliste, Epoche und neue Records signieren und an verbleibende Geräte synchronisieren.

Bereits auf dem widerrufenen Gerät vorhandene Daten und alte Schlüssel können nicht gelöscht werden. Die Rotation stellt sicher, dass es **künftige** Daten nicht entschlüsseln kann, selbst wenn es später Ciphertext erhält.

### 9.5 Backup/Export

- Der `.safeky`-Container enthält den verschlüsselten Vault-Zustand, die verschlüsselten Anhänge, die für die Wiederherstellung nötigen gewrappten Schlüssel und ein authentisiertes Manifest (Digest über den gesamten Container-Inhalt ohne das Manifest, AEAD-geschützt mit einem VaultKey-Subkey).
- Der RootKey wird im Container mit der Master-Passphrase (Argon2id-KEK) und alternativ mit dem Recovery-Code (separates Salt/Argon2id) gewrappt. Ein separater Backup-Passphrasen-Wrap ist in der Alpha nicht implementiert.
- Exporte sind versioniert und enthalten Suite, KDF-Parameter, Epoche und Integritätsschutz (AEAD + Manifest). Klartext-Exporte sind nicht Teil dieser Spezifikation und werden separat behandelt.

## 10. Implementierungsanforderungen

- **Bibliotheken:** Kandidaten sind libcrux (ML-KEM, ML-DSA, X25519, Ed25519) und RustCrypto (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `x25519-dalek`, `ed25519-dalek`, `ml-kem`, `ml-dsa`). Auswahl nach Reifegrad, Auditlage, WASM-/Android-Unterstützung und Performance. Keine selbst implementierten Primitive.
- **Umsetzungsstand (Entwurf):** [`../crates/safeky-crypto`](../crates/safeky-crypto/src/lib.rs) implementiert AEAD, KDF, Hybrid-KEM und Hybrid-Signatur nach diesem Entwurf (40 Unit-Tests inkl. KATs für FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512 und Hybrid-Kombiner). [`../crates/safeky-vault`](../crates/safeky-vault/src/lib.rs) nutzt diese Bausteine für den lokalen Container (RootKey/VaultKey/ItemKeys, Recovery-Code, verschlüsselte Records). Erste Desktop-Messwerte: [`../spikes/crypto-benchmark.md`](../spikes/crypto-benchmark.md). Das `ml-kem`-README (0.3.8) warnt ausdrücklich, dass die Implementierung nie unabhängig auditiert wurde; `ml-dsa` und die Hybrid-Kombiner sind ebenfalls nicht extern auditiert. Die Aufruf- und Wire-Formate werden durch ACVP-KATs und unabhängige Referenzvektoren geprüft; auf ein unabhängiges externes Audit wurde bewusst verzichtet (Restrisiko dokumentiert in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md)). Ein Wechsel auf eine auditierte Implementierung (z. B. libcrux) bleibt eine Option. Die Record- und Container-Formate sind in [`vault-format.md`](vault-format.md) dokumentiert.
- **Konstantzeit:** Vergleich von Tags und Schlüsseln über konstante Zeitprimitiven (`subtle::ConstantTimeEq` für `SymmetricKey`); keine Geheimnisse in Fehlermeldungen oder Debug-Ausgaben.
- **Fehlerbehandlung:** Krypto-Fehler werden nicht in der UI detailliert unterschieden, wenn sie Orakel bilden könnten. Parser lehnen nicht-kanonisches CBOR und unbekannte Suite-IDs ab.
- **Testvektoren:** Known-Answer-Tests für ML-KEM-768 (ACVP KeyGen/Encaps/Decaps), ML-DSA-65 (ACVP KeyGen/SigGen), X25519 (RFC 7748), Ed25519 (RFC 8032), Argon2id (Referenzvektor), XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha A.3.1), HKDF-SHA-512 und die Hybrid-Kombiner (unabhängige Referenzberechnung); Property-Tests für Encode/Decode und Wrap/Unwrap; negative Tests für Downgrade, falsche AAD, manipulierte Signaturen, Low-Order-X25519, ungültige ML-KEM-Keys und Komponenten-Mischung.
- **Fuzzing:** Deterministische Mutations-/Truncation-Tests für Parser (CBOR/Modell, Vault-Container, Sync-Dokumente/Bundles, Transport-Frames, Pairing-Invites, Bitwarden JSON/CSV, KDBX, 1PUX). Coverage-guided Fuzzing mit `cargo-fuzz`/libFuzzer ist noch offen.
- **Speicher:** Zeroize für Schlüssel und Klartext; in Sprachen mit Garbage Collector (Kotlin/JS) werden Geheimnisse möglichst im Rust-/WASM-Core gehalten und nur als kurzlebige Kopien herausgegeben. WASM-Linearmemory lässt sich nicht garantiert sicher löschen; das wird im Threat Model als Restrisiko geführt.

## 11. Offene Review-Fragen

1. Ist der Hybrid-KEM-Kombiner (§ 5) korrekt und deckungsgleich mit einem etablierten Verfahren, oder sollte ein standardisierter Hybrid-KEM (z. B. X-Wing) verwendet werden?
2. Ist die Hybrid-Signatur-Konstruktion (§ 6) sicher gegen Schlüsselmischung und Replay? Sind beide öffentlichen Schlüssel ausreichend im Kontext gebunden?
3. Wie werden kanonisches CBOR und die AAD exakt definiert, inklusive Edge Cases (Duplikate, unendliche Längen, nicht-kanonische Integer)?
4. Key-Commitment-Eigenschaften: Besteht für die gewählten AEAD-Envelopes ein relevantes Risiko, und braucht es eine zusätzliche Commitment-Prüfung?
5. Sind die Argon2id-Parameter auf Low-End-Android und im WASM-Kontext vertretbar? Wie wird die Kalibrierung deterministisch im Header abgebildet?
6. Wie wird der RootKey-Transfer beim Pairing gegen einen kompromittierten Broker/Relay abgesichert? Reicht SAS + hybrides KEM, oder ist ein zusätzlicher Kanal nötig?
7. Wie wird der Recovery-Code kodiert und geprüft, ohne die Entropie zu verringern?
8. Verhalten bei ML-KEM-Decapsulationsfehlern und bei ungültigen X25519-Punkten (einheitliche Fehler, keine Seitenkanäle).
9. Sollen zukünftige Suiten (z. B. ML-KEM-1024, SLH-DSA) vorbereitet werden, und wie wird die Suite-Aushandlung versioniert?
10. **Signatur-Overhead:** Eine hybride Signatur ist 3.373 Bytes groß und Signieren dauert auf dem Desktop ca. 0,5–2,1 ms (zwei Läufe, hohe Varianz). Soll jede Item-Änderung einzeln signiert werden, oder wird pro Sync-Runde ein Batch-/Merkle-Root signiert? Das Sync-Protokoll muss die gewählte Variante abbilden.
11. **Key-Commitment und Hybrid-KEM-Standardisierung:** Vor Implementierungsfreigabe prüfen, ob ein standardisierter Hybrid-KEM (z. B. X-Wing) den Entwurf ersetzen sollte.

### Stand der internen Tiefenprüfung (19. Dezember 2026)

Die offenen Review-Fragen wurden intern/KI-gestützt bewertet; Einzelheiten und Restrisiken stehen in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md):

- **Frage 1/11 (Hybrid-KEM):** Eigener HKDF-SHA-512-Kombiner statt X-Wing; konservativ (beide Shared Secrets im IKM, vollständiges Transkript als Salt, Kontext in Info, kein Fallback, Low-Order-Ablehnung), durch ACVP-KATs und unabhängige Referenzberechnung geprüft. Kein unabhängiges Audit; Wechsel auf X-Wing/libcrux bleibt optionale Härtung.
- **Frage 2 (Hybrid-Signatur):** Beide Komponenten über dieselbe längenpräfixierte domain-getrennte Nachricht, kein Fallback; Public Keys nicht in der Nachricht, aber über `device_id`/Geräteliste gebunden; Komponenten-Mischungstest grün.
- **Frage 8 (ML-KEM/X25519-Fehler):** Low-Order-X25519 wird in Encapsulation und Decapsulation abgelehnt; ML-KEM nutzt implizite Rejection, Fehler schlagen bei AEAD fehl; FIPS-203-KATs belegen Encaps/Decaps.
- **Frage 3/4/5/6/7/9/10:** Kanonisches CBOR, AAD, KDF-Kalibrierung, Pairing-Transkript, Recovery-Code und Signatur-Overhead bleiben wie in den übrigen Entwürfen beschrieben; Key-Commitment über AEAD/Manifest und Transkriptbindung bewertet; WASM-/Android-Kalibrierung und Signatur-Overhead-Optimierung bleiben offene M1-Restpunkte.
- **Entscheidung:** Kein externes Audit; Restrisiko dokumentiert und akzeptiert. Der interne Format-Freeze für Suite `SAFEKY-V1` und die zugehörigen Formate wurde am 19. Dezember 2026 mit [ADR-0008](adr/0008-internal-format-freeze.md) erklärt; Änderungen an Bytes/Labels/AADs/Transkripten/Parametergrenzen erfordern eine neue Version.
