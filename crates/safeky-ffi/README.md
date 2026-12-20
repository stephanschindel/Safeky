<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky FFI (Android-Vorbereitung, M5)

UniFFI-0.33-Bindings des gemeinsamen Rust-Cores für native Clients, primär
die Android-App (Kotlin) in `apps/android`. Der lokale Vault, Pairing-/Sync-Kern,
iroh-Transport, Import/Export und TOTP laufen vollständig über die bestehenden
Crates; die Formate bleiben die intern eingefrorenen v1-Formate aus
[ADR-0008](../../docs/adr/0008-internal-format-freeze.md).

## Bauen und testen

```powershell
cargo test -p safeky-ffi
cargo clippy -p safeky-ffi --all-targets -- -D warnings
```

Kotlin-Bindings erzeugen (Beispiel Windows; unter Linux/macOS entsprechend
`libsafeky_ffi.so` bzw. `libsafeky_ffi.dylib`):

```powershell
cargo build -p safeky-ffi --lib
cargo run -p safeky-ffi --features cli --bin uniffi-bindgen -- `
  generate --library target/debug/safeky_ffi.dll --language kotlin --out-dir build/kotlin
```

Die erzeugte Datei `uniffi/safeky_ffi/safeky_ffi.kt` nutzt JNA und muss zusammen
mit der nativen Bibliothek (`safeky_ffi.dll`/`.so`) in die Android-App
eingebunden werden. Die Skripte unter `apps/android/scripts/` generieren die
Bindings und bauen die nativen Bibliotheken für
`aarch64-linux-android`, `armv7-linux-androideabi` und `x86_64-linux-android`.

## Umfang

- **Vault (`VaultSession`):** Vault erstellen/entsperren (Passphrase oder
  Recovery-Code), Recovery-Passphrase-Reset, Metadaten, Backup-Export/Seal,
  Item-CRUD für Logins, sichere Notizen, Karten und Identitäten inkl.
  TOTP/Passkeys/Passwort-Historie, Ordnerhierarchie, verschlüsselte Anhänge
  (16 MiB pro Datei, 64 MiB gesamt), Passphrase-Wechsel, TOTP-Code pro Login.
- **Import/Export:** lokale Vorschau für Bitwarden JSON (optional
  passwortgeschützt), CSV, KeePass KDBX (Passwort/Keyfile) und 1Password 1PUX;
  atomares Anwenden in einen Vault mit optionalem Import-Ordner; Klartext-Export
  (Bitwarden JSON/CSV) nur mit explizitem `confirmed_plaintext`.
- **OTP:** TOTP/HOTP-Berechnung, `otpauth://`-Parsing/Formatierung, Base32-/
  `otpauth`-Parsing über die Import-Crate.
- **Sync-Kern (`SyncSession`):** Geräteidentität und signierte Geräteliste,
  verschlüsselte SQLite-Persistenz (`open_sync_session`), kausale Item-/
  Ordner-Dokumente inkl. Tombstones, Konfliktabfrage mit Kandidatenwerten
  (`item_conflicts`/`folder_conflicts`) und Auflösung
  (`resolve_item_conflict_*`, `resolve_folder_conflict_*`),
  signierte/verschlüsselte Sync-Bundles (`export_bundle`/`import_bundle`),
  `publish_vault`/`apply_to_vault`, Pairing-Angebot, Commitment, SAS und
  `accept_joiner`.
- **iroh-Transport (`IrohSession`, `PairingJoin`):** `open_iroh_session` bindet
  einen langlebigen iroh-Endpunkt mit stabilem 32-Byte-Transportschlüssel
  (`generate_transport_key`), optionalen Custom-Relays und mDNS
  (`TransportDiscovery`), ohne n0-Preset. `create_invite`, `pending_pairing`,
  `confirm_pairing`, `wait_for_peer`/`learned_peer`, `cancel_pairing`,
  `sync_with_peer`, Konfliktlösung, `revoke_device` (Gerätewiderruf mit
  RootKey-/VaultKey-/Epochenrotation; prüft Passphrase und Recovery-Code) und
  `complete_epoch_rotation` (übernimmt eine per Key-Grant gelieferte neue
  Epoche lokal) decken den Inviter-Flow und bidirektionalen Sync ab;
  `start_pairing_join` + `PairingJoin::confirm` liefern einen frisch
  verschlüsselten Vault samt Recovery-Code und gebundenem Sync-Store.
  `qr_matrix` liefert QR-Matrizen für kurze Texte (der hybride PQ-signierte
  Einladungstext ist zu groß für einen QR-Code; `InviteRecord.qr` ist dann
  `None` und der Einladungstext wird als Text/Datei übertragen).
- **Fehler:** `FfiError` mit kurzen, geheimnisfreien Meldungen; Eingaben werden
  vor dem Aufruf der Core-Crates validiert.

## Nicht enthalten / offene Anschlüsse

- **Kein QR-Scanner:** Die FFI-Schicht rendert QR-Matrizen (`qr_matrix`), aber
  scannen/Kamera ist Sache des Clients (Android nutzt derzeit den
  Einladungstext). Volle Einladungen überschreiten die QR-Kapazität.
- **Android-App:** `apps/android` (Kotlin/Compose, P2P-Sync, Autofill-Service,
  Biometrie/Keystore, SAF-Backups) nutzt die Bindings; Credential
  Manager/Passkeys, Anhangs-/Karten-/Identitäts-UI und Geräte-Smoke-Tests sind
  offen.
- **Android-Bindings:** `uniffi.toml` setzt `java_8_compatible = true`, damit
  die Kotlin-Bindings den JNA-Cleaner statt `java.lang.ref.Cleaner` (API 33+)
  nutzen und auf Android API 26+ laufen. Die Skripte unter `apps/android/scripts/`
  generieren die Bindings und bauen die nativen Bibliotheken per `cargo-ndk`.
- **WASM-/Android-Benchmarks und Kalibrierung** stehen weiter aus;
  `create_vault` nutzt ohne `KdfConfig` die gerätekalibrierten Argon2id-Parameter
  des Core-Crates.

## Sicherheitsgrenzen

- Handgeschriebener Code ist sicheres Rust (`#![deny(unsafe_code)]`); die
  UniFFI-Scaffolding-Schicht bildet die einzige native FFI-Grenze.
- Records mit Geheimnissen implementieren in Rust kein `Debug` und dürfen in
  Kotlin nicht geloggt werden; Fehlermeldungen enthalten keine Passphrasen,
  Schlüssel oder Item-Klartexte.
- Der Klartext-Export verlangt im Client eine erneute Authentifizierung und
  setzt `confirmed_plaintext = true`; das Flag selbst ersetzt keine
  Authentifizierung.
- RootKey/VaultKey werden nicht in `settings` oder der Sync-Datenbank
  gespeichert; die Sync-Datenbank enthält nur verschlüsselte Blobs und den
  Root-Key-Verifier.

## Tests

`tests/ffi_flow.rs` deckt vier End-to-End-Flows ab: Vault-Lebenszyklus mit
CRUD/Ordnern/Anhängen/Passphrase-/Recovery-Restore, Import-Vorschau + Anwenden +
Klartext-Export (inkl. 1PUX-Fixture), OTP/TOTP/HOTP gegen RFC-Testvektoren sowie
Sync-Session mit SQLite-Persistenz, Bundle-Import, Tombstones und
Pairing-Helfern. `tests/transport_flow.rs` testet den iroh-Transport über die
FFI-API: Einladung/QR-Matrix, QR-/SAS-Pairing mit falschem und korrektem SAS,
Erstsnapshot, gelernten Peer, bidirektionalen Sync (`sync_with_peer`) und
stabile Endpoint-ID beim Wiederöffnen mit demselben Transportschlüssel; der
zweite Test deckt Offline-Konflikte mit Kandidaten/Auflösung,
Gerätewiderruf mit Passphrase-/Recovery-Prüfung und Epochenrotation sowie die
Übernahme der neuen Epoche durch ein aktives Altgerät und die Ablehnung des
widerrufenen Geräts ab.
