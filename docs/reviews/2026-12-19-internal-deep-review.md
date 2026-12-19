<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Interne kryptografische und Parser-Tiefenprüfung

- **Status:** Interne, KI-gestützte Tiefenprüfung; **kein unabhängiges Audit** (bewusst nicht beauftragt, Entscheidung vom 19. Dezember 2026); Restrisiken akzeptiert und dokumentiert
- **Datum:** 19. Dezember 2026
- **Gegenstand:** Arbeitsstand auf Basis Commit `76d1210` (M1/M2/M3-Kern, interne Review-Fixes F-01–F-17)
- **Bezug:** [`crypto-spec.md`](../crypto-spec.md), [`sync-protocol.md`](../sync-protocol.md), [`vault-format.md`](../vault-format.md), [`threat-model.md`](../threat-model.md), [`ROADMAP.md`](../ROADMAP.md), [`2026-12-19-internal-security-review.md`](2026-12-19-internal-security-review.md)

> **Entscheidung und Einordnung:** Auf Wunsch des Projekteigentümers wird kein externes
> Krypto-/Protokoll-Audit durch Dritte beauftragt. Die Sicherheitsprüfung erfolgt intern
> bzw. KI-gestützt durch den Entwicklungsagenten; die verbleibenden Risiken werden
> bewusst akzeptiert und hier sowie in den Spezifikationen dokumentiert. Diese Prüfung ist
> **keine** unabhängige Verifikation, keine Side-Channel-Messung, keine formale Analyse
> und keine FIPS-203/204-Zertifizierung. Die Aussage „Audit bestanden“ wird nicht
> verwendet.

## 1. Umfang und Methode

Vertiefte Prüfung der im ersten Review (§7 Grenzen) benannten Lücken:

- Hybrid-KEM-Kombiner (X25519 + ML-KEM-768) und Hybrid-Signatur (Ed25519 + ML-DSA-65)
  gegen etablierte Denkmuster (X-Wing/HPKE-Kombiner bzw. Composite-Signaturen)
- Known-Answer-Tests (KATs) mit externen Standard-/Behördenvektoren:
  - NIST ACVP `ML-KEM-keyGen-FIPS203`, ML-KEM-768 AFT tcId 26
  - NIST ACVP `ML-KEM-encapDecap-FIPS203`, ML-KEM-768 encapsulation AFT tcId 26 und
    decapsulation VAL tcId 86
  - NIST ACVP `ML-DSA-keyGen-FIPS204`, ML-DSA-65 AFT tcId 26
  - NIST ACVP `ML-DSA-sigGen-FIPS204`, ML-DSA-65 external/pure deterministisch, AFT tcId 31
  - RFC 7748 § 5.2 (X25519), RFC 8032 § 7.1 TEST 1 (Ed25519)
  - draft-irtf-cfrg-xchacha-03 Anhang A.3.1 (XChaCha20-Poly1305)
  - Argon2id-Referenzvektor (erzeugt mit `argon2-cffi` 25.1.0 / Referenz-Argon2,
    m=8192 KiB, t=2, p=1, salt `00..0f`)
  - HKDF-SHA-512-Referenzvektor (unabhängige Python-Implementierung mit HMAC-SHA-512)
  - Hybrid-KEM-Kombiner-Referenzvektor (unabhängige Python-Berechnung aus § 5)
- Property-/Negativtests: Low-Order-X25519, ungültiger ML-KEM-Public-Key,
  Komponenten-Mischung bei Hybrid-Signaturen, Kontext-/Nachrichten-Ambiguität,
  Transkript-Bindung aller Eingaben
- Speicher-Hygiene (Zeroize temporärer Seed-Puffer, konstante Zeit für Schlüsselvergleich)
- Parser-Robustheit: `parse_frame` und `PairingInvite::decode` (Größen-/Feldlimits,
  deterministische Mutationsläufe); bestehende Mutations-/Truncation-Tests in Modell,
  Vault, Sync und Importeuren geprüft
- Die Testvektoren liegen als Fixtures unter
  [`crates/safeky-crypto/tests/fixtures/`](../../crates/safeky-crypto/tests/fixtures/)
  (Quelle: NIST-ACVP-Repository, Commit-Stand der `internalProjection.json`-Dateien).

## 2. Hybrid-KEM (X25519 + ML-KEM-768)

**Bewertung:** Der Kombiner ist nicht bytegleich zu X-Wing (X-Wing nutzt einen
SHA3-256-basierten Kombiner über `ss_M || ss_X || ct_X || pk_X || label`), folgt aber
denselben konservativen Prinzipien:

- **IKM enthält beide Shared Secrets** (`ss_X || ss_M`); ein Angreifer muss beide
  Komponenten brechen, um den Schlüssel zu kennen.
- **Transkript bindet beide Public Keys, Ephemeral-Key, ML-KEM-Chiffrat und Kontext**
  längenpräfixiert; es wird als HKDF-`salt` gehasht (SHA-512). `context` steckt zusätzlich
  in `info` (`safeky/v1/kem/shared || context`) – redundant, aber unschädlich und
  domain-getrennt.
- **Kein Fallback:** X25519-Fehler (nicht-kontributorisch/Low-Order) wird abgelehnt;
  ML-KEM nutzt die standardisierte implizite Rejection, ein falsches/ungültiges Chiffrat
  liefert einen anderen Shared Key und schlägt spätestens bei der AEAD-Prüfung fehl.
- FIPS-203-Konformität der `ml-kem`-Implementierung wird durch die ACVP-KATs für
  KeyGen, deterministische Encapsulation und Decapsulation belegt (nicht zertifiziert).
- Die Längenpräfixierung aller Transkriptfelder verhindert Mehrdeutigkeiten; ein
  unabhängig berechneter Referenzwert pinnt die exakte Konstruktion.

**Nachweise:** `mlkem768_fips203_keygen_known_answer`,
`mlkem768_fips203_encaps_decaps_known_answer`, `rfc7748_x25519_known_answer`,
`hybrid_combiner_matches_independent_hkdf_reference`,
`low_order_x25519_components_are_rejected`, `malformed_mlkem_public_key_is_rejected`.

**Restrisiko:** Keine unabhängige kryptografische Analyse; `ml-kem` 0.3.8 ist laut
Crate-Hinweis nicht unabhängig auditiert. Ein Wechsel auf eine auditierte Implementierung
(z. B. libcrux) bleibt eine Option, ist aber kein Blocker der internen Entscheidung.

## 3. Hybrid-Signatur (Ed25519 + ML-DSA-65)

**Bewertung:**

- Beide Signaturen über dieselbe domain-getrennte Nachricht
  `"safeky/v1/sig" || lp(context) || lp(message)`; beide müssen gültig sein
  (`verify_strict` für Ed25519, ML-DSA-65-Verifikation); kein Fallback.
- Längenpräfixierung verhindert das Verschieben von Bytes zwischen `context` und
  `message` (Test `signing_message_is_domain_separated_and_unambiguous`).
- FIPS-204-Konformität der `ml-dsa`-Implementierung durch ACVP-KATs für KeyGen und
  deterministische Signatur (external/pure, mit Kontext) belegt; Ed25519 durch
  RFC-8032-KAT. (Nicht zertifiziert.)
- **Design-Hinweis:** Anders als manche Composite-Signature-Entwürfe enthält die
  signierte Nachricht nicht die beiden Public Keys selbst. Das ist im Safeky-Protokoll
  unkritisch, weil `HybridVerifyingKey` stets als Bestandteil von
  `DevicePublicIdentity` übertragen und über
  `device_id = SHA-512("safeky/v1/device-id" || pk_sig || pk_kem)` sowie die signierte
  Geräteliste/das signierte Pairing-Angebot gebunden wird. Ein Test mit gespliceten
  Komponenten verschiedener Schlüssel (`mixing_components_from_different_keys_fails`)
  bestätigt, dass solche Signaturen abgelehnt werden. Sollten künftige Protokolle
  Hybrid-Verifying-Keys aus ungebundenen Quellen akzeptieren, sind die Public Keys in
  einer neuen Suite-Version in die signierte Nachricht aufzunehmen.

**Nachweise:** `ed25519_rfc8032_known_answer`, `mldsa65_fips204_keygen_known_answer`,
`mldsa65_fips204_siggen_known_answer`, `signing_message_is_domain_separated_and_unambiguous`,
`mixing_components_from_different_keys_fails`, bestehende Tamper-/Fallback-Tests.

**Restrisiko:** Keine unabhängige Analyse; `ml-dsa` 0.1.3 ist laut Crate-Ökosystem nicht
extern auditiert; deterministische Signierung und Bibliotheks-Seitenkanäle nicht formal
geprüft.

## 4. AEAD, KDF und Schlüssel-Hygiene

- XChaCha20-Poly1305: KAT aus draft-irtf-cfrg-xchacha-03 über den `open`-Pfad
  (feste Nonce/Ciphertext/Tag, AAD) plus Tag-Tamper-Negativtest.
- Argon2id: Referenzvektor mit unabhängiger Implementierung (`argon2-cffi`).
- HKDF-SHA-512: unabhängiger Referenzvektor für 32- und 42-Byte-Ausgabe.
- `SymmetricKey` vergleicht Schlüssel jetzt konstantzeitig über `subtle::ConstantTimeEq`
  statt abgeleitetem `PartialEq`.
- Temporäre Seed-Puffer in `HybridSigningKey::to_bytes`/`from_bytes` werden zusätzlich
  zeroized; bestehende `Zeroize`-/`ZeroizeOnDrop`-Pfade unverändert.
- `Debug`-Ausgaben von Schlüsseltypen bleiben redigiert.

**Restrisiko:** Keine Side-Channel-Messungen (Timing, Cache, Power); Zeroize ist
best-effort und kann Compiler-/OS-Kopien (Register, Crash-Dumps, Swap) nicht garantieren.

## 5. Parser-Robustheit

- `parse_frame` (iroh-Transport): lehnt leere Frames, mehr als `MAX_FRAME_FIELDS`,
  abgeschnittene Längen/Felder und riesige Längenangaben vor unbegrenzter Allokation ab;
  deterministischer Mutationslauf prüft Kanonizität akzeptierter Frames.
- `PairingInvite::decode`: Größenlimit, Adresslimit, Duplikate, unbekannte Felder und
  ungültige Adresshinweise werden abgelehnt; deterministischer Mutationslauf über die
  Einladung.
- Bestehende deterministische Mutations-/Truncation-Tests für CBOR/Modell, Vault-Container,
  Sync-Dokumente/Bundles, Bitwarden JSON/CSV, KDBX und 1PUX bleiben grün.
- **Offen:** Kein Coverage-guided Fuzzing mit `cargo-fuzz`/libFuzzer in dieser Umgebung;
  die deterministischen Mutationsläufe sind ein Ersatz, kein vollständiger Fuzz-Nachweis.

## 6. Änderungen in diesem Durchgang

- `crates/safeky-crypto/src/test_support.rs` und `crates/safeky-crypto/tests/fixtures/*`:
  Fixture-Parser und ACVP-Testvektoren.
- `crates/safeky-crypto/src/{aead,kdf,hybrid_kem,hybrid_sig}.rs`: KATs, Negativ-/Property-
  Tests, konstante Zeit für `SymmetricKey`, zusätzliche Zeroize-Schritte.
- `crates/safeky-p2p-iroh/src/tests.rs`: Parser-Robustheitstests für Frame- und
  PairingInvite-Parser.
- Dokumentation: Entscheidung „kein externes Audit“ in Roadmap, Spezifikationen,
  README und Review-Dokumenten nachgeführt.

## 7. Grenzen und akzeptierte Restrisiken

1. **Kein unabhängiges Audit:** Die Prüfung stammt vom selben KI-Agenten, der den Code
   mitentwickelt hat; Bestätigungsfehler und übersehene Angriffsklassen sind möglich.
2. **Keine Bibliotheks-Auditierung:** `ml-kem`, `ml-dsa`, `ed25519-dalek`,
   `x25519-dalek`, `chacha20poly1305`, `argon2`, `hkdf`, `sha2` werden als etablierte
   Implementierungen verwendet und durch KATs geprüft, aber nicht selbst auditiert.
3. **Keine Side-Channel-/Hardware-Analyse**, keine formale Verifikation, kein
   FIPS-Validierungszertifikat.
4. **Kein Coverage-guided Fuzzing** in dieser Umgebung; Parser-Härtung stützt sich auf
   deterministische Mutation, Limits und Tests.
5. **WASM/Android:** Speichergrenzen, Zeroize-Grenzen in WASM und KDF-Kalibrierung auf
   Low-End-Geräten bleiben offen (M1-Rest/M4/M5).
6. **Externe Nachweise:** echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests,
   macOS-/Linux-Smoke-Tests, Code-Signing/Notarisierung und formales Barrierefreiheits-
   Audit bleiben offen.

## 8. Nächste Schritte nach dieser Prüfung

1. ~~Internen Format-Freeze für Vault-/Sync-Formate auf Basis der Golden Vectors erklären
   und in `vault-format.md`/`crypto-spec.md`/`sync-protocol.md` als eingefroren markieren.~~
   **Erledigt am 19. Dezember 2026 mit [ADR-0008](../adr/0008-internal-format-freeze.md).**
2. Offene M3-Punkte im Code schließen (u. a. Live-Neubindung des iroh-Endpunkts bei
   Relay-Änderungen) und Cross-NAT-Testplan umsetzen.
3. M2-Plattformnachweise (macOS/Linux-Smoke-Tests, Signierung) und M1-Rest
   (WASM-/Android-Benchmarks) schließen.
4. Danach M4 (Browser-Extensions/`safeky-wasm`) bzw. M5 (Android/UniFFI) beginnen;
   optional `cargo-fuzz`-Targets für CBOR/Vault/Import/Transport-Frames nachrüsten.
