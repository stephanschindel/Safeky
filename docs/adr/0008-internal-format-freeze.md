<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0008: Interner Format-Freeze für Safeky v1

- **Status:** Accepted
- **Datum:** 2026-12-19
- **Entscheider:in:** Projekteigentümer (Entscheidung auf Basis der internen/KI-gestützten Prüfung)
- **Bezug:** [`crypto-spec.md`](../crypto-spec.md), [`sync-protocol.md`](../sync-protocol.md), [`vault-format.md`](../vault-format.md), [`reviews/2026-12-19-internal-security-review.md`](../reviews/2026-12-19-internal-security-review.md), [`reviews/2026-12-19-internal-deep-review.md`](../reviews/2026-12-19-internal-deep-review.md), ADR-0001–ADR-0007

## Kontext

Die M1-/M2-/M3-Kernformate sind implementiert und durch Golden Vectors, KATs (u. a. NIST
ACVP FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id), deterministische
Parser-Mutationstests sowie zwei interne Sicherheits-/Protokollprüfungen abgesichert.
Der erste interne Review hat die Findings F-01–F-16 behoben; die vertiefte Tiefenprüfung
hat Hybrid-Kombiner, Signaturbindung, Schlüsselvergleich/-hygiene und Parser-Härtung
bewertet.

Ein unabhängiges externes Audit wird auf Wunsch des Projekteigentümers bewusst nicht
beauftragt; die Prüfung erfolgt intern/KI-gestützt und das verbleibende Risiko wird
akzeptiert und dokumentiert. M4 (Browser-Extensions/`safeky-wasm`) und M5 (Android)
setzen stabile Wire-Formate voraus. Ohne Freeze müssten Fehlerkorrekturen und
Erweiterungen sonst parallel in alle Clients getragen werden.

## Entscheidung

Die folgenden Formate und Konstruktionen werden mit Datum **19. Dezember 2026** als
**Safeky v1** intern eingefroren:

1. **Kanonisches CBOR-Profil** (RFC-8949-Teilmenge, Sortierung, Längen-/Ganzzahlregeln,
   Decoder-Limits) sowie alle Payload-Schemata mit `schema: 1`: Item, Folder, Login,
   TOTP, Passkey, Card, Identity, Custom Fields, Attachments, Password History.
2. **Vault- und Backup-Format `safeky-vault-v1`** inklusive Item-Record
   (`safeky-item-v1`), Attachment-Record (`safeky-attachment-v1`), Meta
   (`safeky-meta-v1`), Manifest (`safeky-manifest-v1`), AAD-Maps, KDF-/Wrap-Kontexten,
   Recovery-Code-Kodierung und Grenzwerten.
3. **Krypto-Suite `SAFEKY-V1`** inklusive XChaCha20-Poly1305, Argon2id-Baseline/
   Kalibrierungsregeln, HKDF-SHA-512-Domain-Separation, Hybrid-KEM-Transkript/Kombiner
   (X25519 + ML-KEM-768), Hybrid-Signatur-Nachricht/Domain-Separation (Ed25519 +
   ML-DSA-65) und Geräte-ID-Ableitung.
4. **Sync-/Pairing-Wire-Format v1** inklusive `safeky-pairing-offer-v1`,
   `safeky-invite-v1`, `safeky-device-list-v1`, `PairingBundle`, `EpochKeyGrant`,
   Sync-Bundle/Item-/Folder-/Attachment-Records, Frame-Kodierung
   (Kind + längenpräfixierte Felder, max. 8 Felder) und ALPNs `safeky-sync/1` bzw.
   `safeky-pair/1`.
5. **Lokales SQLite-Sync-Store-Format v3** (verschlüsselte Persistenz mit
   Root-Key-Verifier und versiegelter Geräteliste).

**Änderungsregel:** Innerhalb von v1 sind keine Änderungen an kodierten Bytes, Feldmengen,
Feldtypen, AAD-/Transkript-Konstruktionen, Domain-Labels, Formatstrings oder
Schlüsselableitungen zulässig. Decoder lehnen unbekannte Schema-/Format-/Suite-Versionen
und unbekannte Felder ab; Erweiterungen erfordern daher eine neue Schema-, Format-,
Suite- oder Protokollversion (inklusive neuer Golden Vectors und KATs) und eine
Kompatibilitätsentscheidung. Implementierungsänderungen, die Bytes und Semantik von v1
nicht verändern, bleiben erlaubt.

**Nicht eingefroren** sind: UI-Texte und QR-Darstellungsdetails, Relay-/Discovery-
Konfiguration und Selfhosting-Doku, Performance-/Transportoptimierungen (Delta-/Chunking
nur mit neuer Protokollversion), plattformspezifische Builds/Signierung sowie
Betriebs-/Feldnachweise (Cross-NAT, macOS/Linux-Smoke-Tests). Sync-Metadaten oder
Device-Signaturen im lokalen `.safeky`-Container sind nicht Teil von v1 und würden ein
neues Container-Format erfordern.

## Konsequenzen

### Positiv

- M4/M5 und weitere Clients können gegen stabile v1-Formate entwickelt werden.
- Golden Vectors, KATs und Parser-Tests dienen als Regressionsschutz für den Freeze.
- Neue Prüfungen/Testvektoren können ergänzt werden, ohne das Wire-Format zu ändern.

### Negativ / Risiken

- **Kein unabhängiges Audit:** Der Freeze basiert auf interner/KI-gestützter Prüfung.
  Bestätigungsfehler, übersehene Angriffsklassen, fehlende Side-Channel-Analysen und die
  nicht extern auditierten Krypto-Bibliotheken bleiben akzeptierte Restrisiken
  ([`reviews/2026-12-19-internal-deep-review.md`](../reviews/2026-12-19-internal-deep-review.md)).
- Fehler in v1-Formaten sind nur mit einer neuen Format-/Suite-/Protokollversion
  korrigierbar; bestehende Vaults/Backups/Sync-Stores benötigen dann einen
  Migrations-/Kompatibilitätspfad.
- Die noch offenen M1-/M3-Themen (Coverage-guided Fuzzing, Signatur-Overhead-Optimierung,
  Delta-/Chunking, Cross-NAT-Feldtests) können den Freeze nicht mehr stillschweigend
  verändern.

### Folgearbeiten

- M4 (Extensions/`safeky-wasm`) und M5 (Android/UniFFI) gegen die eingefrorenen v1-Formate
  beginnen.
- Offene M3-/M2-Punkte (Live-Endpunkt-Neubindung, Cross-NAT-Feldtests,
  macOS-/Linux-Smoke-Tests, Signierung) unabhängig vom Format-Freeze schließen.
- Optional `cargo-fuzz`-Targets und WASM-/Android-Benchmarks ergänzen.
- Bei jeder künftigen Formatänderung: neues ADR, Versionsbump, Golden Vectors/KATs und
  Update der Spezifikationen.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Freeze bis zu einem externen Audit verschieben | Externes Audit wird bewusst nicht beauftragt; würde M4/M5 ohne technischen Mehrwert blockieren. Restrisiko wird ohnehin akzeptiert und dokumentiert. |
| Kein Freeze, Formate weiter als Entwurf führen | M4/M5 könnten nicht stabil gegen Wire-Formate entwickeln; Golden Vectors/KATs würden ihren Schutzcharakter verlieren. |
| Sofortige neue Versionierung ohne Freeze-Erklärung | Erzeugt unnötige Formatwechsel; die vorhandenen v1-Nachweise sind ausreichend für einen internen Freeze. |

## Referenzen

- [`../crypto-spec.md`](../crypto-spec.md)
- [`../sync-protocol.md`](../sync-protocol.md)
- [`../vault-format.md`](../vault-format.md)
- [`../reviews/2026-12-19-internal-security-review.md`](../reviews/2026-12-19-internal-security-review.md)
- [`../reviews/2026-12-19-internal-deep-review.md`](../reviews/2026-12-19-internal-deep-review.md)
- [`../ROADMAP.md`](../ROADMAP.md)
