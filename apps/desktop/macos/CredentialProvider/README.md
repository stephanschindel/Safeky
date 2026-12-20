# SPDX-License-Identifier: GPL-3.0-or-later

# macOS Credential Provider Extension (M6)

Dieser Ordner enthält die Swift-Quellen der nativen macOS-Credential-Provider-
Extension für Passkeys (macOS 14+). Die Extension enthält **keine
kryptografischen Schlüssel**: Sie übersetzt `AuthenticationServices`-Anfragen in
das authentifizierte lokale Broker-Protokoll (`passkey_create`, `passkey_get`)
und spricht ausschließlich über den Unix-Socket im App-Group-Container mit der
Safeky-Desktop-App.

## Dateien

- `CredentialProvider/CredentialProviderViewController.swift` – Implementierung
  von `ASCredentialProviderViewController` für Passkey-Registrierung,
  Assertions und `provideCredentialWithoutUserInteraction`.
- `CredentialProvider/BrokerClient.swift` – authentifizierter Unix-Socket-Client
  (`broker.sock` + `broker.token`, kein TCP-Port).
- `CredentialProvider/Info.plist` – NSExtension-Deklaration mit
  `ProvidesPasskeys = true`.
- `CredentialProvider/CredentialProvider.entitlements` – App-Group
  `group.org.safeky.desktop` und AutoFill-Credential-Provider-Entitlement.

## Xcode-Integration

Die Extension wird als eigenes App-Extension-Target in das Tauri-macOS-Bundle
eingebettet (Signierung/Notarisierung ist noch offen, siehe `BUILDING.md`):

1. Neues Target „Credential Provider Extension“ (App Extension, macOS 14+)
   anlegen und die drei Swift-/Plist-Dateien übernehmen.
2. `Info.plist` als Extension-Info.plist setzen; `Principal Class` auf
   `$(PRODUCT_MODULE_NAME).CredentialProviderViewController` belassen.
3. Entitlements für Extension **und** Haupt-App setzen:
   - `com.apple.security.app-sandbox = YES` (Extension)
   - `com.apple.security.application-groups = [group.org.safeky.desktop]`
   - `com.apple.developer.authentication-services.autofill-credential-provider = YES`
4. Die Extension in `Contents/PlugIns` des `Safeky.app`-Bundles einbetten und
   mit derselben Team-ID signieren.
5. Die Haupt-App muss den App-Group-Container `group.org.safeky.desktop`
   verwenden dürfen. Der Desktop-Broker legt dort `broker.sock` und
   `broker.token` ab (siehe `apps/desktop/src-tauri/src/broker.rs`).
6. In den macOS-Systemeinstellungen unter „Passwörter → AutoFill“ die Safeky-
   Extension aktivieren und mit einer echten Relying Party testen.

## Sicherheitsgrenzen

- **User Verification:** `provideCredentialWithoutUserInteraction` sendet
  bewusst `user_verified = false`; der Broker lehnt das ab und die Extension
  liefert `ASExtensionError.userInteractionRequired`, damit macOS den
  interaktiven Systemdialog zeigt. Die interaktive Assertion sendet
  `user_verified = true`, weil macOS die Berechtigung vor dem Callback
  einholt.
- **ES256 only:** Der Broker erstellt und signiert ausschließlich ES256-
  Passkeys (`fmt: none`, keine Attestierung, keine Extensions).
- **Signierung/Notarisierung:** Die Extension ist in dieser Umgebung nicht
  kompilierbar/getestet (Windows-Host); Xcode-SDK-Namen können je nach
  macOS-Version minimal abweichen und müssen beim ersten macOS-Build geprüft
  werden.
