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
eingebettet. Der Build ist über XcodeGen automatisiert
(`apps/desktop/macos/project.yml`, Skripte im `scripts/`-Ordner):

1. `bash scripts/build-macos-credential-provider.sh /tmp/safeky-provider-build`
   erzeugt mit `xcodegen`/`xcodebuild` das Release-`.appex` (ohne Signatur).
2. `CODESIGN_IDENTITY="Developer ID Application: ..." bash scripts/embed-macos-credential-provider.sh <Pfad>/Safeky.app`
   kopiert `SafekyCredentialProvider.appex` nach `Contents/PlugIns` und signiert
   Extension und App neu (ohne `CODESIGN_IDENTITY` ad-hoc, z. B. für CI).
3. Für die reguläre Xcode-Entwicklung `apps/desktop/macos/project.yml` mit
   XcodeGen öffnen/konvertieren; das Target `SafekyCredentialProvider` nutzt die
   Dateien in diesem Ordner.
4. Entitlements für Extension **und** Haupt-App setzen:
   - `com.apple.security.app-sandbox = YES` (Extension)
   - `com.apple.security.application-groups = [group.org.safeky.desktop]`
   - `com.apple.developer.authentication-services.autofill-credential-provider = YES`
   Für Developer-ID-/App-Store-Verteilung müssen passende Provisioning-Profile
   (Team-ID, App Group, AutoFill-Credential-Provider) hinterlegt sein.
5. Die Haupt-App muss den App-Group-Container `group.org.safeky.desktop`
   verwenden dürfen. Der Desktop-Broker legt dort `broker.sock` und
   `broker.token` ab (siehe `apps/desktop/src-tauri/src/broker.rs`).
6. In den macOS-Systemeinstellungen unter „Passwörter → AutoFill“ die Safeky-
   Extension aktivieren und mit einer echten Relying Party testen.

Der CI-Workflow (`macos-15`) installiert XcodeGen, baut die Extension und bettet
sie ad-hoc in das Universal-`Safeky.app`-Artefakt ein.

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
