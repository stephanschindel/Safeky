<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0002: Tauri 2 als Desktop-Framework

- **Status:** Accepted
- **Datum:** 2026-12-18
- **Entscheidung:** Tauri 2 mit Rust-Host und TypeScript-UI für Windows, macOS und Linux; sicherheitskritische Plattformintegrationen werden nativ ergänzt.

## Kontext

Safeky braucht Desktop-Apps für drei Betriebssysteme. Eine gemeinsame Rust-Basis ist gewünscht. Gleichzeitig müssen native Fähigkeiten integriert werden:

- Windows-11-Passkey-Provider (Plugin-API, MSIX-Paket, Windows Hello),
- macOS-Credential-Provider (native App-Extension, Swift),
- systemnahe Funktionen wie Tray, Autostart, sichere Speicherung und IPC.

Drei vollständig getrennte native UI-Codebasen (WinUI, SwiftUI, GTK) wären für ein kleines Team teuer und langsam.

## Entscheidung

1. **Tauri 2** wird das Desktop-Framework. Der Rust-Host enthält den Safeky-Core; die UI wird mit TypeScript im System-WebView umgesetzt.
2. **Native Adapter** ergänzen Tauri dort, wo das Betriebssystem es verlangt:
   - Windows: COM-/WinRT-Adapter für den Passkey-Provider, MSIX-Paketierung.
   - macOS: Swift-App-Extension für den Credential-Provider.
3. Die Desktop-App betreibt einen **optionalen Tray-Agenten** als P2P-Sync-Knoten und authentifizierten lokalen Broker für Extensions und OS-Provider.
4. Die WebView-UI erhält keine unnötigen Tauri-Berechtigungen: keine Shell-, Dateisystem- oder uneingeschränkten Netzwerk-Plugins; nur explizit definierte Commands und eine strikte Content-Security-Policy. Es werden keine externen Webinhalte geladen.
5. Die endgültige Paketierung (insbesondere MSIX und macOS-App-Extension) wird in M0 durch Spikes geklärt.

## Konsequenzen

### Positiv

- Eine UI-Codebasis für drei Desktop-Betriebssysteme.
- Rust-Core, Krypto und P2P laufen nativ im Host-Prozess.
- Native Provider bleiben möglich, ohne die gesamte UI nativ zu schreiben.
- Geringerer Ressourcenverbrauch als Electron.

### Negativ / Risiken

- Die UI läuft im System-WebView; Darstellung und Sicherheits-Updates hängen vom Betriebssystem ab.
- MSIX-Paketierung ist bei Tauri nicht selbstverständlich und muss geprüft werden.
- macOS-App-Extensions mit Tauri zu bündeln erfordert zusätzlichen Swift-/Xcode-Aufwand.
- WebView-Kontext kann kompromittiert werden, wenn XSS oder eine fehlerhafte CSP auftritt; die UI darf keine Geheimnisse unnötig lange halten.
- Kein vollständig einheitliches Look-and-feel über alle Betriebssysteme.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Drei native UI-Codebasen (WinUI 3, SwiftUI, GTK/libadwaita) | Höchster Native-Grad, aber dreifacher UI-Aufwand und drei Sprachen/Toolchains |
| Rust-UI-Framework (Slint, Dioxus, iced) | Eine Sprache, aber geringere Plattformintegration, Barrierefreiheit und Ökosystemreife |
| Electron | Größerer Ressourcenverbrauch und zusätzliche Chromium-Angriffsfläche; Rust-Core müsste per Sidecar/IPC angebunden werden |
| Flutter Desktop | Gute UI-Konsistenz, aber zusätzliche Laufzeit und Brücken zum Rust-Core; native Passkey-Integrationen bleiben Sonderaufwand |

## Referenzen

- [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- [`../ROADMAP.md`](../ROADMAP.md) (M0-Spike, M6)
- [`../threat-model.md`](../threat-model.md)
