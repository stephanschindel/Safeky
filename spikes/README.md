<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# M0-Spikes – Statusübersicht

Stand: 2026-12-18. Diese Übersicht wird während M0 fortgeschrieben.

| Spike | Ziel | Status | Ergebnis / Blocker |
|---|---|---|---|
| Transport: iroh vs. libp2p | QUIC, Relay-Pfad, Build-Größe, lokale Verbindung | **Durchgeführt (Smoke)** | [ADR-0005](../docs/adr/0005-p2p-transport-iroh.md): iroh 1.7; Produktion ohne n0-Preset. Echte NAT-Tests offen (M3). |
| Tauri-Tray + Build | Minimale Tauri-2-App mit Tray-Icon, CSP, ohne Zusatz-Plugins | **Durchgeführt (Windows)** | Baut und startet mit Tray-Icon unter Windows 11; Details in [`tauri-tray/README.md`](tauri-tray/README.md). macOS/Linux-Builds offen. |
| Windows-MSIX | Tauri-App als MSIX paketieren | **Recherche** | Tauri 2 hat kein eigenes MSIX-Target. Windows SDK 10.0.26100 und `makeappx.exe` sind vorhanden; `winapp` CLI oder `@choochmeque/tauri-windows-bundle` als Paketierungsschritt prüfen. Der eigentliche Passkey-Plugin-Adapter (COM/`IPluginAuthenticator`) ist ein separater Spike. |
| Passkey Chrome | `chrome.webAuthenticationProxy`: anhängen, Events empfangen | **Skelett angelegt, Test offen** | `spikes/passkey-chrome/`; Chrome 158 vorhanden, automatisierter Lauf mit steuerbarem Chromium steht aus. |
| Passkey Android | `CredentialProviderService` mit Test-RP | **Blockiert** | Kein Android SDK, kein `adb`, kein Emulator/Gerät in dieser Umgebung. |
| Passkey Windows | Plugin-Provider mit Windows Hello | **Offen** | Windows 11 Build 26200 vorhanden; COM-Adapter, Registrierung und paketierte App nötig. |
| Passkey macOS | Credential-Provider-App-Extension | **Blockiert** | Kein macOS/Xcode in dieser Umgebung. |
| Import/Export | Bitwarden JSON, CSV, KDBX, 1PUX | **Umgesetzt (Kern)** | `safeky-import`/`safeky-export`: Bitwarden JSON (unverschlüsselt), CSV, KDBX (Passwort/Keyfile, Test mit generierter KDBX) und 1PUX (Fixture); verschlüsselte Bitwarden-Formate, Anhänge und Passkeys offen. |
| Hybrid-Krypto-Benchmark | KEM/Signaturen in Rust, WASM, Android | **Durchgeführt (Desktop x86_64)** | [`crypto-benchmark.md`](crypto-benchmark.md): RustCrypto-Entwurf implementiert, 26 Tests grün. Argon2id ~95–102 ms, Hybrid-KEM < 0,1 ms, Hybrid-Signatur 0,5–2,1 ms / 3.373 B. WASM/Android und Audit offen. |
| Sync-Merge-Referenz | MV-Register + Konfliktregeln | **Umgesetzt (M1-Vorarbeit)** | `crates/safeky-sync`, 11 Tests grün; Review-Fehler in `docs/sync-protocol.md` korrigiert. |
| M3-Sync-Kern & Transport | Geräteidentität, Pairing über Transport, Geräteliste/Widerruf, 3-Geräte-Merge, Custom-Relay/mDNS | **Umgesetzt (Entwurf)** | `crates/safeky-p2p` (15 Tests): Pairing-Bundle mit RootKey/VaultKey/Geräteliste, Item-Abbildung, 3-Geräte-Offline-Edits/Löschungen/Konflikte, Widerruf mit Epochenrotation/Key-Grant/Rollback, Tombstone-Bereinigung, SQLite-Store; `crates/safeky-p2p-iroh` (6 Tests): Pairing mit SAS über iroh, Revocation/Stale-Grant über Netzwerk, Relay-only mit lokalem `iroh-relay` ohne Klartext, MemoryLookup-Discovery; `safeky-vault` `rotate_keys`/`from_paired`; CLI-Referenzbefehle. **Offen:** Endnutzer-UI/Tray-Agent (M2), echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests, externe Prüfung. |
| M1-Core-Crates | `safeky-crypto`, `safeky-model`, `safeky-vault`, `safeky-cli` | **Weit fortgeschritten (Entwurf)** | `safeky-sync`, `safeky-crypto`, `safeky-model`, `safeky-vault` (Single-File-Container, Recovery, 13 Tests) und `safeky-cli` (interaktiv) vorhanden. Offen: Crypto-Review, inkrementeller SQLite-Store, Sync-Metadaten/Signaturen, Fuzzing, Container-Golden-Vectors. |
