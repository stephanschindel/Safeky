<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky Desktop bauen (Windows, macOS, Linux)

Diese Anleitung beschreibt Voraussetzungen, Build-Befehle und Paketausgaben der Tauri-2-App [`apps/desktop`](README.md). Die App nutzt denselben Rust-Core wie die CLI; plattformspezifische Paketierung und Dateidialoge sind im Rust-Host gekapselt.

## Gemeinsame Voraussetzungen

- Rust 1.91 oder neuer (Edition 2024); empfohlen: aktuelles Stable-Toolchain.
- Node.js 20 oder neuer (CI nutzt Node 22) und npm.
- WebView-Laufzeit des Systems: WebView2 (Windows 11 vorinstalliert), WKWebView (macOS), WebKitGTK 4.1 (Linux).
- `npm ci` im Verzeichnis `apps/desktop` installiert die Tauri-CLI passend zum Lockfile.
- Die Desktop-App liegt außerhalb des Root-Cargo-Workspaces (`exclude = ["apps/desktop/src-tauri"]`) und nutzt die Core-Crates per Pfad; `cargo test`/`cargo clippy` für die App laufen in `apps/desktop/src-tauri`.

## Linux (Debian/Ubuntu)

Systempakete (Ubuntu 22.04/24.04, Debian 12+):

```bash
sudo apt-get update
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev \
  libgtk-3-dev patchelf libfuse2
```

Fedora (äquivalente Pakete, Paketnamen können je nach Release variieren):

```bash
sudo dnf install webkit2gtk4.1-devel gtk3-devel librsvg2-devel \
  libappindicator-gtk3-devel openssl-devel patchelf fuse
```

Arch Linux:

```bash
sudo pacman -S --needed webkit2gtk-4.1 gtk3 librsvg libayatana-appindicator \
  base-devel openssl patchelf fuse2
```

Bauen:

```bash
cd apps/desktop
./scripts/build-linux.sh          # prüft pkg-config, npm ci, deb + AppImage
# oder manuell:
npm ci
npm run build:linux               # tauri build --bundles deb,appimage
```

Ausgaben:

- `apps/desktop/src-tauri/target/release/bundle/deb/Safeky_*.deb`
- `apps/desktop/src-tauri/target/release/bundle/appimage/Safeky_*.AppImage`

Hinweise:

- `tauri.linux.conf.json` setzt die Linux-Bundle-Targets auf `deb` und `appimage` (kein RPM/Pacman-Target, um keine zusätzlichen Distro-Tools im Standardbuild zu verlangen).
- Bei AppImage-Builds in Containern/CI ggf. `APPIMAGE_EXTRACT_AND_RUN=1` setzen (im CI-Workflow gesetzt).
- **Tray:** Das Tray-Symbol nutzt AppIndicator (Paket `libayatana-appindicator3-dev` zum Bauen, Host-Bibliothek zur Laufzeit). Fehlt der AppIndicator-Host auf einem minimalen Desktop, startet die App trotzdem; das Tray wird dann nicht angezeigt und das Schließen des Fensters beendet die App normal, statt sie unsichtbar im Hintergrund zu lassen.
- Dateidialoge nutzen den GTK3-Backend von `rfd` (keine xdg-desktop-portal-Abhängigkeit), passend zur GTK3-Laufzeit von Tauri.
- Dateiberechtigungen: Das App-Datenverzeichnis wird auf `0700`, Vault-, Sync-Store-, Settings-, Backup- und Exportdateien auf `0600` gesetzt (soweit vom Dateisystem unterstützt).

## macOS

Voraussetzungen:

- macOS 10.15+ (Deployment-Target in `tauri.macos.conf.json`), Xcode Command Line Tools (`xcode-select --install`).
- Rust mit beiden Apple-Targets für einen Universal-Build:

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

Bauen:

```bash
cd apps/desktop
./scripts/build-macos.sh          # installiert Targets, npm ci, Universal-Build
# oder manuell:
npm ci
npm run build:mac                 # Universal (arm64 + x86_64)
npm run build:mac:host            # nur Host-Architektur
```

Ausgaben (Universal-Target):

- `apps/desktop/src-tauri/target/universal-apple-darwin/release/bundle/macos/Safeky.app`
- `apps/desktop/src-tauri/target/universal-apple-darwin/release/bundle/dmg/Safeky_*.dmg`

Hinweise:

- Die App registriert unter macOS ein Standard-App-Menü (`Menu::default`) mit Quit (`Cmd+Q`), damit sich die App auch bei ausgeblendetem Fenster beenden lässt.
- Schließen des Fensters blendet es in den Tray aus (sofern das Tray-Symbol erstellt wurde); „Beenden“ im Tray-Menü oder `Cmd+Q` beendet die App.
- **macOS-Credential-Provider-Extension (M6):** Quellen, `Info.plist` und Entitlements liegen unter `macos/CredentialProvider/`, die XcodeGen-Spezifikation unter `macos/project.yml`. Voraussetzungen: macOS 14+ SDK, Xcode und XcodeGen (`brew install xcodegen`). Build:
  ```bash
  bash scripts/build-macos-credential-provider.sh /tmp/safeky-provider-build
  ```
  Einbetten in das gebaute `Safeky.app` (signiert Extension und App neu; `CODESIGN_IDENTITY` setzen für Developer ID):
  ```bash
  CODESIGN_IDENTITY="Developer ID Application: ..." \
    bash scripts/embed-macos-credential-provider.sh \
    src-tauri/target/universal-apple-darwin/release/bundle/macos/Safeky.app
  ```
  Die Extension benötigt die App-Group `group.org.safeky.desktop` und die AutoFill-Credential-Provider-Entitlement; für die Verteilung sind passende Provisioning-Profile/Team-ID sowie Developer-ID-Signierung + Notarisierung erforderlich. In den macOS-Systemeinstellungen unter „Passwörter → AutoFill“ aktivieren und mit einer Relying Party testen; der Desktop-Broker legt `broker.sock`/`broker.token` im App-Group-Container ab.
- **Signierung/Notarisierung:** Der Standardbuild ist unsigniert/ad-hoc. Für eine Weitergabe außerhalb der Entwicklungsmaschine muss die App mit einer Developer-ID signiert und notarisiert werden (Tauri-Umgebungsvariablen wie `APPLE_SIGNING_IDENTITY`, `APPLE_CERTIFICATE`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` bzw. `APPLE_API_KEY`; Gate für M7). Unsignierte DMGs können von Gatekeeper blockiert werden.
- `tauri.macos.conf.json` setzt `app`/`dmg` als Targets und `minimumSystemVersion` 10.15.

## Windows

Voraussetzungen: Rust (MSVC-Toolchain), Node.js, WebView2, Visual Studio Build Tools (C++/Windows SDK).

```powershell
cd apps\desktop
npm ci
npm run build:win                 # NSIS-Installer
npm run build:debug               # Debug-Binary ohne Bundle
npm run build                     # alle Targets laut tauri.windows.conf.json (NSIS)
```

Ausgabe: `apps\desktop\src-tauri\target\release\bundle\nsis\Safeky_*-setup.exe`.

Hinweise: Die MSIX-Paketierung samt Windows-Passkey-Provider (`IPluginAuthenticator`, COM-`ExeServer`, Windows Hello) erfolgt über `scripts/build-windows-msix.ps1` (siehe `windows/AppxManifest.xml.template`, Provider unter `windows-provider/`). Voraussetzung: Windows 11 24H2/25H2 mit aktuellem Plugin-API-Update (Build >= 26100.6725), Windows SDK (`makeappx.exe`, `signtool.exe`) und ein MSIX-Signaturzertifikat.

**MSIX-Signatur und Verteilung (M6):**

- **Entwicklung/Test:** `powershell -ExecutionPolicy Bypass -File scripts/new-windows-dev-cert.ps1` erzeugt ein selbstsigniertes Code-Signing-Zertifikat (`CN=Safeky contributors`) im Benutzerprofil und vertraut es – elevated zusätzlich in `LocalMachine\TrustedPeople` und `LocalMachine\Root`. Danach `scripts/build-windows-msix.ps1 -CertPath <pfx> -CertPassword <pw>` bauen. Hinweis: In einer nicht-elevated Sitzung kann `Add-AppxPackage` die Vertrauenskette trotz `CurrentUser\Root` ablehnen; Installation/Test daher elevated oder mit Developer Mode/Enterprise-Sideloading und lokalem Zertifikat ausführen.
- **Test der paketierten App/Provider:** `scripts/test-windows-provider.ps1 -MsixPath <msix> -CerPath <cer>` (elevated) installiert das Paket, startet die paketierte App per Shell-Activation, prüft `WebAuthNPluginGetAuthenticatorState` (Registrierung), `broker.token` und die Provider-Logs. Mit `-OpenTestPage` wird `windows/test-rp.html` über `http://localhost:8765/test-rp.html` bereitgestellt. `-Uninstall` entfernt das Paket wieder.
- **OS-/Browser-Testmatrix (manuell, erforderlich für echte Systemdialoge):**
  1. Safeky-Desktop-Vault entsperren; Provider in den Windows-Einstellungen für Passkeys/erweiterte Authentifizierung aktivieren.
  2. `python -m http.server 8765 --bind 127.0.0.1 --directory apps/desktop/windows` und `http://localhost:8765/test-rp.html` in Edge/Chrome öffnen.
  3. **Erstellen:** Dialog zeigt Safeky/Windows Hello; nach UV erscheint der Passkey im entsperrten Vault (Login/Passkey-Metadaten). Broker-/Sync-Persistenz prüfen.
  4. **Anmelden:** Mit vorhandenem Passkey über Systemdialog (Allow-List) anmelden; Sign-Counter im Vault steigt, Windows-Hello-UV wird verlangt.
  5. Fehlerfälle: gesperrter Vault (Provider meldet gesperrt/kein Erfolg), abgebrochene Windows-Hello-Abfrage (`NTE_USER_CANCELLED`), nicht unterstützte Algorithmen, falsche RP-ID/Allow-List.
- **Produktion:** Authenticode-/Microsoft-Store-Zertifikat bzw. CA-signiertes Zertifikat mit Publisher `CN=<Organisation>` (muss mit `AppxManifest.xml.template` übereinstimmen) und Zeitstempel verwenden; Signatur über `signtool sign /fd SHA256 /tr <RFC3161-URL> /td SHA256 /f <pfx> /p <pw> <msix>`. Private Schlüssel nie ins Repository legen. Unsignierte MSIX aus dem CI-Release-Artefakt muss vor Verteilung entsprechend signiert werden. `rfd` nutzt den nativen Windows-Dateidialog.

## Datenverzeichnisse zur Laufzeit

| Plattform | Verzeichnis |
|---|---|
| Windows | `%APPDATA%\org.safeky.desktop` |
| macOS | `~/Library/Application Support/org.safeky.desktop` |
| Linux | `$XDG_DATA_HOME/org.safeky.desktop` bzw. `~/.local/share/org.safeky.desktop` |

Enthalten sind `vault.safeky`, `sync.db` und `settings.json` (Transport-Schlüssel und Peer-Hinweise; keine Vault-Schlüssel).

## CI-Workflow

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) baut und testet die Desktop-App auf:

- **ubuntu-22.04:** Linux-Abhängigkeiten, Backend-Tests, Clippy, Kontrast-Check, `deb` + `AppImage`, Upload als `safeky-desktop-linux`.
- **macos-15:** Universal-Build (`arm64` + `x86_64`), Backend-Tests, Clippy, `.app.zip` + `.dmg`, XcodeGen-/xcodebuild-Build und Ad-hoc-Einbettung der Credential-Provider-Extension (`scripts/embed-macos-credential-provider.sh`), Upload als `safeky-desktop-macos`.
- **windows-latest:** Backend-Tests, Windows-Passkey-Provider-Tests, NSIS-Installer, signiertes Test-MSIX mit temporärem Dev-Zertifikat, Smoke-Test der paketierten App/Provider-Registrierung (`scripts/test-windows-provider.ps1`), unsigniertes MSIX-Paket für das Artefakt, Upload als `safeky-desktop-windows`.

Der Workflow läuft bei Pushes auf `main`, Pull Requests, manuell (`workflow_dispatch`) und bei Tags `v*` (Tag-Builds veröffentlichen alle Artefakte als GitHub Release).

## Verifikationsstatus

- **Windows 11 (Build 26200):** `cargo test` (8 Backend-Tests inkl. Backup-Restore-Drill mit Ordnern/Anhängen/Merge und Passkey-Provider-Flow), `cargo test`/`cargo clippy --all-targets -- -D warnings` im `windows-provider` (Release-Build), `node scripts/check-contrast.mjs`, `node scripts/check-accessibility.mjs`, `npm run build:debug` und Start geprüft. MSIX-Build mit selbstsigniertem Entwicklungszertifikat (`build-windows-msix.ps1 -CertPath/-CertPassword`) und `makeappx`/`signtool` lokal erfolgreich; die Installation/Registrierung des paketierten Providers (`test-windows-provider.ps1`) benötigt elevate Rechte bzw. Developer Mode und läuft im CI-Smoke-Test auf `windows-latest`.
- **macOS/Linux:** Build-Konfiguration, plattformspezifische Tauri-Configs, Skripte und CI-Workflow sind eingerichtet; die macOS-Credential-Provider-Extension wird per XcodeGen/xcodebuild im CI gebaut und ad-hoc eingebettet. Lokale macOS-/Linux-Smoke-Tests (Tray, Dateidialoge, Gatekeeper/Notarisierung, Paketinstallation) und echte Developer-ID-Signierung/Notarisierung bleiben in der Windows-Entwicklungsumgebung offen. Die Windows-Hello-/Browser-Testmatrix mit `windows/test-rp.html` ist manuell auf einer echten Windows-11-Desktop-Sitzung durchzuführen (CI prüft Paketierung, Start und auf Windows-Client die Plugin-Registrierung, nicht den interaktiven Hello-Dialog; auf `windows-latest`/Windows Server wird die Plugin-Registrierung erwartungsgemäß übersprungen). **21. Dezember 2026:** macOS-Credential-Provider-Extension (Xcode 16.4/macOS-SDK 15.5) wurde in CI gebaut und ad-hoc in `Safeky.app` eingebettet; Windows-Test-MSIX wurde in CI signiert, installiert und gestartet, unsigniertes MSIX-Artefakt erzeugt.

## Bezug

- [`README.md`](README.md)
- [`docs/ROADMAP.md`](../../docs/ROADMAP.md)
- [`docs/adr/0002-tauri-desktop.md`](../../docs/adr/0002-tauri-desktop.md)
