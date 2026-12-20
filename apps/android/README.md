<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Android (Alpha-Entwurf, M5)

Native Android-App (Kotlin, Jetpack Compose, minSdk 26) auf Basis des
gemeinsamen Rust-Cores und der UniFFI-Bindings aus
[`crates/safeky-ffi`](../../crates/safeky-ffi/README.md). Der Vault bleibt
vollständig lokal und offline; die `INTERNET`-Berechtigung wird ausschließlich
für den optionalen P2P-Sync über iroh (QUIC, mDNS, konfigurierbare Custom-Relays)
genutzt – es gibt keinen Safeky-Server und kein Konto.

## Voraussetzungen

- JDK 17+ (AGP 9.5), Android SDK Platform 36 und Build-Tools 36.1.0
- Rust 1.91+ mit Android-Targets:
  `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`
- Android NDK (r28+) und `cargo-ndk` (`cargo install cargo-ndk`) für die
  nativen Bibliotheken
- `ANDROID_HOME`/`ANDROID_SDK_ROOT` und `ANDROID_NDK_HOME` bzw. `NDK_HOME`
  gesetzt (oder `local.properties` mit `sdk.dir`)

## Bauen

Die UniFFI-Kotlin-Bindings werden aus `crates/safeky-ffi` erzeugt (nicht
eingecheckt, siehe `.gitignore`):

```powershell
cd apps/android
powershell -ExecutionPolicy Bypass -File scripts/generate-bindings.ps1
```

Unter Linux/macOS: `./scripts/generate-bindings.sh`.

Danach die nativen Bibliotheken für die Android-ABIs bauen:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-native.ps1
```

Unter Linux/macOS: `./scripts/build-native.sh`. Die `.so`-Dateien landen unter
`app/src/main/jniLibs/<abi>/libsafeky_ffi.so` und werden ebenfalls nicht
eingecheckt.

Debug-APK bauen:

```powershell
.\gradlew.bat assembleDebug
```

bzw. `./gradlew assembleDebug` (unter Linux/macOS ggf. vorher
`chmod +x gradlew`). Für Geräte/Emulatoren: `adb install
app/build/outputs/apk/debug/app-debug.apk`. Release-Signierung folgt in M7.

## Funktionen (Alpha-Stand)

- **Onboarding & Entsperren:** Vault anlegen (Argon2id, Passphrase min. 12
  Zeichen), einmalige Anzeige des Recovery-Codes mit Bestätigung, Entsperren
  per Passphrase oder Recovery-Code, optionaler biometrischer Komfort-Unlock.
- **Vault-UI (Compose, Deutsch):** Suche über Titel/Benutzername/URL/Tags,
  Ordnerfilter, Ordner anlegen sowie Ordner verwalten (umbenennen, in der
  Hierarchie verschieben, löschen mit Ablehnung nicht leerer Ordner), Item-Liste,
  Detailansicht mit Anzeigen/Kopieren von Benutzername/Passwort/URL/TOTP,
  Karten- und Identitätsdaten (Kartennummer/CVV standardmäßig maskiert,
  Kopieren, Clipboard best effort nach 30 s geleert), TOTP-Code mit Restzeit,
  Passwort-Historie; Login-, Notiz-, Karten- und Identitäts-Editor (inkl.
  Ordnerzuordnung, Tags, TOTP als `otpauth://`-URI oder Base32), Löschen mit
  Rückfrage.
- **Anhänge (SAF):** Dateien bis 16 MiB pro Datei (64 MiB gesamt) an Einträge
  anhängen, verschlüsselt herunterladen und entfernen; Größe/Medientyp werden
  angezeigt, der Blob bleibt bis zum Download nur verschlüsselt im Vault.
- **Lokaler Speicher:** Nur der verschlüsselte `.safeky`-Container
  (`filesDir/vault.safeky`) wird atomar geschrieben; Sitzung, Schlüssel und
  Klartext bleiben im Speicher. Android-Auto-Backup/Device-Transfer ist per
  Manifest und Rules deaktiviert.
- **Auto-Lock:** Hintergrund-Timeout (einstellbar 0/1/5/15/30/60 Minuten,
  Standard 15; 0 = aus) über `ProcessLifecycleObserver`.
- **Biometrie/Keystore:** AES-256-GCM-Schlüssel im Android Keystore mit
  `setUserAuthenticationRequired(true)` und `BIOMETRIC_STRONG`; die
  Master-Passphrase wird nach Biometrie-Bestätigung verschlüsselt abgelegt.
  Passphrase-Fallback bleibt immer verfügbar. Deaktivieren, Passphrase-Wechsel
  und Backup-Restore löschen Ciphertext und Keystore-Schlüssel.
- **Backup/Restore (SAF):** Verschlüsselter `.safeky`-Export und -Restore über
  den System-Dateiauswähler; Restore per Passphrase oder Recovery-Code,
  ersetzt den lokalen Vault. Import aus Bitwarden JSON (optional
  passwortgeschützt), CSV, KeePass KDBX (Passwort und/oder optionales Keyfile
  über den Dateiauswähler, Keyfile bleibt flüchtig) und 1Password 1PUX mit
  Vorschau/Warnungen und optionalem Import-Ordner. Klartext-Export (Bitwarden
  JSON/CSV) nur nach erneuter Passphrase-Bestätigung.
- **AutofillService:** Web-Formulare im Browser werden anhand exakter
  Host-Übereinstimmung (`webDomain` == Host einer gespeicherten Login-URL,
  Groß-/Kleinschreibung egal) mit Benutzername/Passwort gefüllt; Benutzername/
  E-Mail- und Passwortfelder werden über `autofillHints` erkannt. Bei
  gesperrtem Vault werden keine Datensätze angeboten; maximal 10 Vorschläge.
  Speichern per Autofill ist noch nicht implementiert.
- **P2P-Sync über iroh (Alpha):** Geräteliste anzeigen, Invite erstellen und
  SAS-basiert bestätigen (`IrohSession`), Pairing als neues Gerät per
  Einladungstext im Onboarding (`PairingJoin`, inkl. neuem Vault und
  Recovery-Code), Peers mit gelerntem Endpoint/Adresshinweisen speichern und
  bidirektional synchronisieren (`sync_with_peer`), Gerätewiderruf mit
  Schlüsselrotation (Passphrase + Recovery-Code erforderlich; entfernt den
  Peer lokal), Übernahme einer vom Peer gelieferten neuen Epoche
  (`complete_epoch_rotation` mit Passphrase + Recovery-Code) sowie
  Konfliktlöse-UI für Item-/Ordner-Feldkonflikte und Lösch-/Bearbeiten-Konflikte
  (Kandidatenwerte auswählen bzw. Eintrag/Ordner behalten oder endgültig
  löschen; Übernahme in den Vault, sobald keine Konflikte mehr offen sind),
  optional eigene Relay-URLs konfigurieren; manueller Sync-Bundle-Export/-Import
  bleibt als Fallback. `INTERNET`/`ACCESS_NETWORK_STATE` sind dafür im Manifest
  gesetzt.
- **Darstellung:** Vier lokale Farbschemata (Hell, Dunkel, System, Hoher
  Kontrast) über gemeinsame Compose-Farbrollen.

## Sicherheits- und Entwurfsgrenzen (bewusst offen)

- **Kein QR-Scanner / kein QR für volle Einladungen:** Der hybride
  post-quanten-signierte Einladungstext ist zu groß für einen QR-Code; die
  Android-UI überträgt ihn daher als kopierbaren Text. `qr_matrix` in der
  FFI-Schicht kann kurze Texte als Matrix liefern, Kamera-Scanning ist nicht
  angebunden.
- **Kein CredentialProviderService/Passkey-Provider:** Android-14-Credential-
  Manager, Passkey-Erstellung/-Anmeldung (ES256) und Passkey-Verwaltungs-UI
  fehlen; die FFI-Schicht hat derzeit keine WebAuthn-/Signier-Bindings.
- **Anhänge:** Die UI entfernt den Blob lokal und die Referenz; gelöschte
  Anhangs-Blobs werden (wie am Desktop) noch nicht per Tombstone im Sync-Bundle
  bereinigt, verwaiste Blobs können auf Peers verbleiben. Download über SAF
  schreibt die Datei an den vom Nutzer gewählten Ort.
- **Karten/Identitäten:** Alle Modellfelder werden angezeigt und bearbeitet;
  Validierung von Ablaufmonat/-jahr erfolgt in UI und Core.
- **Verschlüsselte Bitwarden-Exporte mit Kontoschlüssel** werden nicht
  unterstützt (klare Fehlermeldung).
- **Biometrie:** Komfortfunktion; ein kompromittiertes Gerät oder Root kann
  den App-Prozess angreifen. Kein biometrisches Unlock ohne vorherige
  Einrichtung; keine Hardware-Key-/PRF-Unterstützung.
- **Autofill:** Nur Browser-Webformulare mit `webDomain`, keine nativen Apps,
  keine Shadow-DOM-/Cross-Origin-Iframe-Formulare, keine Speichern-Vorschläge.
  Android liefert keinen Scheme/Port, daher Host- statt vollständiger
  Origin-Prüfung.
- **Keine automatisierten Tests:** Unit-/Instrumentationstests (Compose-UI,
  Autofill-Parsing, Keystore) und echte Geräte-/Emulator-Smoke-Tests stehen
  noch aus; die FFI-Logik selbst ist in `crates/safeky-ffi` getestet.
- **Kein externes Audit:** Alpha-Entwurf; Restrisiken siehe
  [`docs/reviews/2026-12-19-internal-deep-review.md`](../../docs/reviews/2026-12-19-internal-deep-review.md).

## Verifikation (Windows 11, 19./20. Dezember 2026)

- `scripts/generate-bindings.ps1` → Kotlin-Bindings erzeugt (UniFFI 0.33,
  `java_8_compatible` über [`crates/safeky-ffi/uniffi.toml`](../../crates/safeky-ffi/uniffi.toml)
  für Android API 26+ ohne `java.lang.ref.Cleaner`-Abhängigkeit).
- `scripts/build-native.ps1` mit NDK 28.2.13676358 und cargo-ndk 4.1.2 →
  `libsafeky_ffi.so`, `libiroh.so` und `libiroh_relay.so` für `arm64-v8a`,
  `armeabi-v7a` und `x86_64` gebaut.
- `.\gradlew.bat clean assembleDebug lintDebug` (Gradle 9.6.0, AGP 9.5.3,
  JDK 25, Android SDK Platform 36, Build-Tools 36.1.0) → `BUILD SUCCESSFUL`,
  Lint ohne Fehler (nur Versions-/Stilhinweise, u. a. JNA-16-KB-Alignment).
- APK `app/build/outputs/apk/debug/app-debug.apk` (ca. 71 MB) enthält
  `libsafeky_ffi.so`, `libiroh.so`, `libiroh_relay.so` und JNA für alle drei
  ABIs; `aapt2 dump permissions` bestätigt `USE_BIOMETRIC`,
  `USE_FINGERPRINT`, `INTERNET`, `ACCESS_NETWORK_STATE` sowie die
  AndroidX-interne Permission.
- **Emulator-Smoke-Test (Android 36, `google_apis` x86_64, Headless):**
  `adb install -r` erfolgreich, `MainActivity` startet ohne Crash,
  Onboarding zeigt auch „Per Einladung paaren“, Vault-Erstellung mit
  Passphrase und einmaligem Recovery-Code funktioniert, Einstellungen öffnen,
  Sync-Screen bindet den iroh-Endpunkt und zeigt die Geräteliste (Revision 1),
  „Neues Gerät paaren“ erzeugt einen `safeky-invite-v1`-Einladungstext; keine
  `AndroidRuntime`-Fehler.
- **Transport-Stand (FFI):** `cargo test --workspace` (inkl. `transport_flow`:
  QR-Matrix, SAS-Pairing mit falschem/korrektem Code, Erstsnapshot,
  Peer-Lernen, bidirektionaler iroh-Sync, stabile Endpoint-ID) grün; neuer
  Test `conflict_resolution_revocation_and_epoch_update` deckt Drei-Geräte-
  Paarung, Offline-Feldkonflikt mit Kandidaten/Auflösung, Widerruf mit
  falscher/richtiger Passphrase, Epochenrotation sowie abgelehnten Widerruf
  des widerrufenen Geräts ab.
- **Android-Build (20. Dezember 2026):** Bindings neu generiert,
  `.\gradlew.bat compileDebugKotlin` und `.\gradlew.bat lintDebug` mit Android
  SDK 36 erfolgreich (ohne native `jniLibs`); neuer UI-Umfang: Ordnerverwaltung,
  Anhänge (SAF), Karten-/Identitäts-Editor und KDBX-Keyfile-Auswahl.
- **Offen:** Zwei-Geräte-/Mehrgeräte-Paarung und Sync zwischen echtem
  Android-Gerät und Desktop (Cross-NAT/CGNAT), UI-/Autofill-/Biometrie-Smoke-
  Tests, Instrumentationstests, Release-Signierung.

## Struktur

- `app/src/main/java/org/safeky/android/MainActivity.kt` – Einstieg, Navigation,
  Recovery-Code-Dialog.
- `data/VaultRepository.kt` – FFI-Sitzungen, atomare Container-Speicherung,
  Auto-Lock-nahe Vault-Operationen, Import/Export, Sync-Bundles.
- `data/AppSettings.kt` – lokale Einstellungen (Theme, Auto-Lock, Gerätename,
  Biometrie-Flag, Relay-URLs, Peers, Transportschlüssel).
- `crypto/BiometricUnlock.kt` – Keystore-Schlüssel und BiometricPrompt.
- `autofill/SafekyAutofillService.kt` – AutofillService mit
  `AssistStructure`-Parsing.
- `ui/` – Compose-Screens (`LockScreen` inkl. Pairing-Join,
  `VaultScreens`, `SettingsScreens`, `SyncScreen` mit Invite/SAS/Peers/Relays),
  Theme, Clipboard-Helfer.
- `scripts/` – Bindings-Generierung und cargo-ndk-Build.
