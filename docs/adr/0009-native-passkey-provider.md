<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0009: Native Passkey-Provider (Windows-Plugin und macOS-Extension)

- **Status:** Accepted
- **Datum:** 2026-12-20
- **Entscheidung:** Native Passkey-Provider nutzen einen gemeinsamen Rust-WebAuthn-Kern (`safeky-passkey`) und einen authentifizierten lokalen Broker. Windows 11 setzt `IPluginAuthenticator` als COM-Server mit Windows-Hello-User-Verification und MSIX-Paket um; macOS setzt eine schlanke Swift-Credential-Provider-Extension ohne eigene Schlüssel um.

## Kontext

M6 verlangt OS-weite Passkey-Erstellung und -Anmeldung über Systemdialoge. Die
Vault- und Kryptoformate sind mit ADR-0008 eingefroren; Passkeys liegen bereits
verschlüsselt als `safeky-model::Passkey` im Vault. Windows 11 (24H2/25H2+)
bietet die WebAuthn-Plugin-API (`IPluginAuthenticator`, CTAP2-CBOR,
`WebAuthNPluginPerformUserVerification`, COM-Registrierung über das
Appx-Manifest). macOS 14+ bietet die Credential-Provider-App-Extension
(`ASCredentialProviderViewController`, `ProvidesPasskeys`).

Der Provider darf keine Private Keys außerhalb des Vaults speichern oder
ungeprüfte Aufrufe akzeptieren. Der Broker darf keinen TCP-Port öffnen und muss
eine entsperrte Sitzung sowie User Verification verlangen.

## Entscheidung

1. **Gemeinsamer WebAuthn-Kern:** Neues Crate `safeky-passkey` implementiert
   ES256-Erstellung (`fmt: none`, COSE EC2/P-256, AAGUID, UP/UV/BE/BS/AT-Flags),
   Assertions-Signaturen mit Sign-Counter-Fortschreibung, strikte RP-ID-/
   Origin-Prüfung und die CTAP2-CBOR-Konvertierung für Windows. Private Keys
   bleiben 32-Byte-P-256-Skalare im verschlüsselten Vault.
2. **Broker-Erweiterung:** `safeky-bridge` und der Desktop-Broker stellen
   authentifizierte Methoden `passkey_status`, `passkeys_list`,
   `passkey_create` und `passkey_get` bereit. Die Passkey-Methoden verlangen
   `user_verified = true` und eine entsperrte Sitzung; Liste/Erstellung/Abfrage
   arbeiten auf dem entsperrten Vault und persistieren/synchronisieren
   Änderungen wie normale Item-Bearbeitungen. Fehler werden als stabile Codes
   (`vault_locked`, `passkey_not_found`, `passkey_already_exists`,
   `user_verification_required`) geliefert.
3. **Windows-Provider:** Eigenständiger COM-Server `safeky-passkey-provider`
   (`apps/desktop/windows-provider`, exkludiert vom Root-Workspace):
   - prüft die Plattform-Signatur der CTAP2-Anfrage über
     `WebAuthNPluginGetOperationSigningPublicKey` + CNG-Verifikation,
   - parst CTAP2-Requests, fordert Windows Hello per
     `WebAuthNPluginPerformUserVerification` an und verifiziert die
     UV-Signatur über `WebAuthNPluginGetUserVerificationPublicKey`,
   - ruft ausschließlich den lokalen Broker (Named Pipe + `broker.token`),
   - meldet `GetLockStatus` anhand des Broker-Status und unterstützt
     `CancelOperation`,
   - synchronisiert Credential-Metadaten für Browser-Autofill über
     `WebAuthNPluginAuthenticatorAddCredentials`/`RemoveAllCredentials`.
   Die COM-Klasse (`b0f6a2e8-3c5d-4a97-9e1f-6d4b8c2a7f10`) wird über das
   MSIX-Manifest (`apps/desktop/windows/AppxManifest.xml.template`) registriert;
   das Build-Skript `scripts/build-windows-msix.ps1` baut und paketiert
   Desktop-App + Provider. Die Desktop-App startet den Provider beim Start zur
   Registrierung und nach Entsperren/Passkey-Änderungen zur Metadaten-
   Synchronisierung.
4. **macOS-Provider:** Swift-Credential-Provider-Extension unter
   `apps/desktop/macos/CredentialProvider` mit `BrokerClient` (Unix-Socket +
   Token im App-Group-Container `group.org.safeky.desktop`,
   `ProvidesPasskeys`). Die Extension implementiert keine Kryptografie; der
   Broker spiegelt Token/Socket auf macOS in den App-Group-Container.
   `provideCredentialWithoutUserInteraction` sendet `user_verified = false`,
   damit der Broker ablehnt und macOS den interaktiven Systemdialog zeigt.
5. **Grenzen:** Nur ES256, `fmt: none`, kein Attestation-Zertifikat und keine
   WebAuthn-Extensions. Windows erfordert Windows 11 24H2/25H2 mit
   Plugin-API-Update (Build ≥ 26100.6725). Signierung/Notarisierung und echte
   OS-/Browser-Testmatrix bleiben plattformabhängige Nachweise.

## Konsequenzen

### Positiv

- Ein einziger geprüfter ES256-/CTAP2-Kern für Windows, macOS und künftige
  Clients; keine Private-Key-Kopien außerhalb des Vaults.
- Broker-Protokoll ist ohne TCP-Port und mit Token + lokaler IPC abgesichert;
  User Verification wird plattformseitig erzwungen (Windows Hello bzw.
  macOS-Systemdialog).
- Passkey-Erstellung wird automatisch in den Vault gespeichert und über den
  bestehenden P2P-Sync verteilt.

### Negativ / Risiken

- Windows-Plugin-API ist jung und experimentell-nahe; COM-/CTAP2-Details müssen
  auf realen Windows-11-Builds mit Browsern getestet werden.
- Die macOS-Extension benötigt Xcode-Einbettung, App-Group-Entitlements und
  Signierung/Notarisierung; in der Windows-Entwicklungsumgebung ist sie nicht
  kompilierbar.
- Ein kompromittierter lokaler Benutzerprozess mit Zugriff auf `broker.token`
  kann Broker-Methoden aufrufen; das entspricht der bestehenden
  Extension-Bridge-Grenze (Schutz durch Benutzerprofil/Dateirechte, keine
  Cross-User-Isolation).

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Native Provider-Logik direkt in Swift/C# duplizieren | Zwei Krypto-/CBOR-Implementierungen, Abweichungsrisiko; Private-Key-Handling außerhalb des Rust-Cores |
| Broker über localhost-TCP | Verstoß gegen die Broker-Anforderung (kein offener Port), zusätzliche Angriffsfläche |
| Passkeys nur in der Browser-Extension | Kein OS-weiter Systemdialog möglich; M6 verlangt Windows/macOS-Provider |
| Attestierung/weitere Algorithmen in M6 | Zusätzlicher Scope; ES256 mit `fmt: none` deckt die bestehenden Passkeys und Relying Parties ab |

## Referenzen

- [`../ROADMAP.md`](../ROADMAP.md) (M6)
- [`../ARCHITECTURE.md`](../ARCHITECTURE.md) (§ 3.5, § 4.2)
- [`../crypto-spec.md`](../crypto-spec.md), [`../vault-format.md`](../vault-format.md)
- [`../../crates/safeky-passkey/src/lib.rs`](../../crates/safeky-passkey/src/lib.rs)
- [`../../apps/desktop/README.md`](../../apps/desktop/README.md)
- [`../../apps/desktop/windows-provider`](../../apps/desktop/windows-provider)
- [`../../apps/desktop/macos/CredentialProvider`](../../apps/desktop/macos/CredentialProvider)
