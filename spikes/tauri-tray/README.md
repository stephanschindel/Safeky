<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# M0-Spike: Tauri 2 mit Tray-Icon

Ziel: Prüfen, dass eine minimale Tauri-2-App auf Windows baut und startet, ein System-Tray-Icon erzeugen kann und ohne zusätzliche Plugins bzw. Remote-Inhalte auskommt.

## Aufbau

- `dist/` – statische UI (HTML/CSS/JS), keine externen Ressourcen, keine Inline-Skripte.
- `src-tauri/` – Rust-Host mit `tauri = { version = "2", features = ["tray-icon"] }`.
- `src-tauri/tauri.conf.json` – strikte CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:`), keine Plugins, keine Dev-URL.
- `src-tauri/capabilities/default.json` – nur `core:default` für das Hauptfenster.
- `src-tauri/src/main.rs` – erstellt einen `TrayIconBuilder` mit dem Standard-App-Icon, keine eigenen Commands, keine Shell-/Dateisystem-/Netzwerk-Plugins.
- `src-tauri/icons/` – mit `npx tauri icon app-icon.png` erzeugte Icons (inkl. `icon.ico`).

## Befehle

```powershell
npm install
npx tauri icon app-icon.png   # nur nötig, wenn Icons neu erzeugt werden sollen
npx tauri build --debug
```

## Ergebnis (Windows 11 Build 26200, Rust 1.100.0, Node 26.15.0, Tauri CLI 2.13.1)

- Build erfolgreich: `src-tauri/target/debug/safeky-tauri-spike.exe` (13.072.384 Bytes, Debug).
- Start geprüft: Prozess läuft nach 4 Sekunden, Fenstertitel „Safeky Tauri Spike“, `Responding=True`; `TrayIconBuilder::build` liefert keinen Fehler.
- Der erste Build scheiterte zweimal an Kleinigkeiten, die für die echte App relevant sind:
  1. `tauri-build` verlangt `src-tauri/icons/icon.ico`, auch wenn `bundle.active = false` ist. Lösung: Icons mit `tauri icon` erzeugen.
  2. `tauri::image::Image::from_bytes` ist in Tauri 2.13 nur mit Feature `image-png` verfügbar. Lösung im Spike: `app.default_window_icon().cloned()` verwenden. Die echte App sollte entweder das Feature gezielt aktivieren oder Icons über die Tauri-Konfiguration beziehen.
- Nach dem ersten (fehlgeschlagenen) Kompilieren der Abhängigkeiten dauerte der erfolgreiche Build 28,54 Sekunden.

## Einschränkungen und offene Punkte

- **Kein MSIX.** Tauri 2 hat kein eigenes MSIX-Bundle-Target (nur NSIS/MSI). Für den Windows-Passkey-Provider braucht die App Paketidentität. Die Windows SDK Tools (`makeappx.exe`, `signtool.exe`) sind auf dieser Maschine vorhanden; als Nächstes sind `winapp` CLI (Microsoft) oder `@choochmeque/tauri-windows-bundle` zu evaluieren. Dieser Schritt wurde noch nicht ausgeführt.
- **Kein Passkey-Plugin-Adapter.** COM/`IPluginAuthenticator`, Registrierung und Windows-Hello-User-Verification sind ein separater Spike.
- **Nur Windows geprüft.** macOS/Linux-Builds, Tray-Verhalten auf macOS/Linux und die Swift-App-Extension sind in dieser Umgebung nicht testbar.
- Die UI ist ein minimaler Platzhalter; es geht nur um die App-Hülle, CSP, Capabilities und Tray-Fähigkeit.

## Bezug

- [`docs/adr/0002-tauri-desktop.md`](../../docs/adr/0002-tauri-desktop.md)
- [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md)
- [`../README.md`](../README.md)
