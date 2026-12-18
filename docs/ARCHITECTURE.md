<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Architektur

- **Status:** Entwurf (M0)
- **Stand:** 18. Dezember 2026
- **Bezug:** [`ROADMAP.md`](ROADMAP.md), [`crypto-spec.md`](crypto-spec.md), [`sync-protocol.md`](sync-protocol.md), [`threat-model.md`](threat-model.md)

Dieses Dokument beschreibt die geplante Systemarchitektur von Safeky. Detailfragen zu Kryptografie und Sync stehen in den verlinkten Spezifikationen. Alle Aussagen sind Planungsstand und werden durch Spikes und Reviews geschärft.

## 1. Ziele und Randbedingungen

Safeky ist ein **persönlicher, local-first Passwort-Manager** für einen Eigentümer und mehrere Geräte. Die wichtigsten Randbedingungen:

- Kein zentraler Sync-Server, kein Benutzerkonto, kein SaaS.
- Direct-P2P-Synchronisation zwischen Desktop- und Android-Geräten; Browser-Extensions nutzen die Desktop-App als Broker.
- Rust als gemeinsamer Kern; Tauri 2 als Desktop-Rahmen; Kotlin/Compose auf Android; TypeScript + WASM in den Extensions.
- Hybride Post-Quantum-Kryptografie, Zero Knowledge, versionierte Formate.
- Open Source unter GPL-3.0-or-later.
- v1.0 ohne Teilen, Teams, Enterprise-Funktionen, iOS und asynchronen Sync-Briefkasten.

## 2. Systemüberblick

```text
                         ┌──────────────────────────────────────────┐
                         │             Safeky Desktop               │
                         │  Tauri 2 UI (TypeScript, System-WebView) │
                         │  ┌────────────────────────────────────┐  │
                         │  │ Rust-Host + Tray-Agent             │  │
                         │  │  Safeky-Core (crypto, vault, sync, │  │
                         │  │  p2p, import/export)               │  │
                         │  │  lokaler Broker + P2P-Knoten       │  │
                         │  └───────────────┬────────────────────┘  │
                         └──────────┬───────┼───────────────┬─────────┘
                                    │       │               │
                     Native Messaging│      │QUIC/P2P       │lokale IPC
                                    │       │               │(authentifiziert)
                    ┌───────────────▼──┐  ┌─▼────────────┐  ┌▼────────────────────┐
                    │ Browser-Extension│  │ Android-App  │  │ OS-Passkey-Provider │
                    │ Chrome / Firefox │  │ Kotlin +     │  │ Windows 11 / macOS  │
                    │ TS + WASM-Core   │  │ UniFFI-Core  │  │ (native Adapter)    │
                    └──────────────────┘  └──────────────┘  └─────────────────────┘

        Relay / Rendezvous (optional, nur Transport-Fallback, speichert keine Vault-Daten)
```

### Datenfluss in einem Satz

Alle sensitiven Inhalte werden lokal mit dem Vault-Schlüssel verschlüsselt. Synchronisiert werden nur verschlüsselte Item-Records, verschlüsselte Anhänge und nicht-sensitive kausale Metadaten – direkt zwischen gepaarten Geräten, transportverschlüsselt und signiert.

## 3. Komponenten

### 3.1 Rust-Core

| Crate | Verantwortung |
|---|---|
| `safeky-crypto` | Primitive, Hybrid-KEM, Hybrid-Signaturen, KDF, AEAD, Key Wrapping, Envelopes, Zeroize-Helfer |
| `safeky-model` | Kanonisches Datenmodell, Validierung, Serialisierung (deterministisches CBOR) |
| `safeky-vault` | Vault-Zustand, Items, Historie, Konfliktauflösung, lokale Persistenz, In-Memory-Suche |
| `safeky-sync` | Merge-Logik (MV-Register), State-Digests, Sync-Zustandsmaschine, Snapshot-Erzeugung |
| `safeky-p2p` | Transport-Abstraktion, Discovery, Verbindungsaufbau, Relay-Fallback, Pairing-Kanal |
| `safeky-import` | Parser und Mapping für Fremdformate |
| `safeky-export` | Verschlüsselte `.safeky`-Container und Klartext-Exporte |
| `safeky-wasm` | WebAssembly-Bindings für die Extensions (Umfang wird in M4 präzisiert) |
| `safeky-ffi` | UniFFI-Bindings für Android |
| `safeky-cli` | Referenz-Client für Tests, Diagnose und Entwicklungsarbeit |

Grundsätze:

- Der Core kennt keine UI. Er stellt typisierte Operationen bereit; Geheimnisse werden so lange wie möglich innerhalb des Cores gehalten.
- **Kanonische Serialisierung:** Verschlüsselte und signierte Strukturen verwenden deterministisches CBOR (RFC 8949). JSON ist Import-/Export- und Diagnoseformat, nicht das Format für kryptografische Envelopes.
- Alle Parser für Fremdformate sind untrusted Input und erhalten Limits, Fuzzing und klare Fehlercodes ohne Geheimnisse.
- Keine Panics mit Secrets in Fehlermeldungen; keine Debug-Ausgaben von Schlüsseln oder Klartext.

### 3.2 Desktop-App (Tauri 2)

- Tauri 2 mit Rust-Host und TypeScript-UI im System-WebView.
- Der Rust-Host bindet den Core direkt ein.
- **Tray-Agent (optional):** hält den P2P-Knoten und den lokalen Broker am Leben, auch wenn das Fenster geschlossen ist. Der Nutzer entscheidet über Autostart und Tray-Verhalten.
- **Lokaler Broker:** authentifizierte IPC (Named Pipe unter Windows, Unix-Socket unter macOS/Linux) mit Peer-Prüfung; kein offener TCP-/localhost-Port.
- **UI-Härtung:** strikte Content-Security-Policy, keine externen Webinhalte, keine unnötigen Tauri-Plugins (kein Shell-, Dateisystem- oder Netzwerk-Plugin ohne expliziten Bedarf), Commands mit minimalen Rechten.
- Die UI hält Klartext-Secrets nur so lange wie für die Anzeige nötig; Auto-Lock und Zeroize lösen den Zustand beim Sperren.

### 3.3 Android-App

- Kotlin + Jetpack Compose; Einbindung des Rust-Cores per UniFFI.
- Autofill-Service für Passwörter auf älteren Android-Versionen; `CredentialProviderService` (Credential Manager) für Passwörter und Passkeys ab Android 14, zuverlässig ab Android 15 / GMS-zertifiziert.
- BiometricPrompt und Android Keystore schützen einen optionalen gerätegebundenen Unlock-Schlüssel; der Keystore ersetzt nicht die Vault-Kryptografie.
- Die App ist ein vollwertiger P2P-Knoten. Sync läuft beim Öffnen der App, optional über einen vom Nutzer aktivierten Foreground-Service.

### 3.4 Browser-Extensions

- Chrome und Firefox, Manifest V3, gemeinsame Codebasis mit browserspezifischen Manifesten und Adaptern.
- Lokaler Vault in der Extension über den Rust-Core als WebAssembly; Autofill, TOTP und Passkey-Verwaltung funktionieren auch ohne Desktop-App (dann ohne P2P-Sync).
- **Desktop-Brücke:** Ein Native-Messaging-Host (vom Desktop-Installer registriert) verbindet die Extension mit der Desktop-App für P2P-Sync und Passkey-Broker. Die Herkunft der Nachrichten wird geprüft; die Extension-ID wird fest zugelassen.
- **Chrome:** `chrome.webAuthenticationProxy` für Passkey-Erstellung und -Nutzung.
- **Firefox:** Passkeys können gespeichert und verwaltet werden; ein Provider für beliebige Websites ist ohne entsprechende Browser-API nicht möglich.

### 3.5 Native Passkey-Provider

| Plattform | Mechanismus | Zusätzlicher Aufwand |
|---|---|---|
| Windows 11 (24H2/25H2+) | WebAuthn-Plugin-API, COM `IPluginAuthenticator`, Windows Hello, MSIX-Paket | MSIX-Paketierung für Tauri, nativer Adapter, lokaler Broker |
| macOS 14+ | Credential-Provider-App-Extension (Swift), User Verification über System | Swift-Code, Xcode-Projektintegration, Signierung/Notarisierung |
| Linux | Chromium-Extension über `webAuthenticationProxy` | Keine OS-Provider-API vorhanden |
| Firefox | Keine Provider-API für fremde Websites | Dokumentierte Lücke; ggf. später über OS-Provider, wenn unterstützt |

Der Broker prüft die Herkunft des Aufrufs, verlangt eine entsperrte Sitzung und führt User Verification gemäß Plattformvorgabe durch. Passkey-Erstellung und -Nutzung müssen RP-ID, Origin, `clientDataHash`, User Presence/Verification und Backup-Flags korrekt behandeln.

## 4. Datenmodell

Das konkrete kanonische CBOR-Schema der Item- und Ordner-Payloads steht in [`vault-format.md`](vault-format.md) und ist in [`../crates/safeky-model`](../crates/safeky-model/src/lib.rs) umgesetzt.

### 4.1 Entitäten

| Entität | Beschreibung |
|---|---|
| `Vault` | Persönlicher Vault mit Root-Key-Bindung, aktuellem Schlüssel-Epoch, Items, Ordnern, Einstellungen |
| `Item` | Ein verschlüsselter Eintrag; Typ, Felder, Historie, Anhänge, kausale Metadaten |
| `Device` | Gepaartes Gerät mit hybriden Identitätsschlüsseln, Anzeigename, Status, Vertrauenszeitpunkt |
| `Attachment` | Verschlüsselter Blob mit eigener Kennung, Metadaten im Item, eigener Schlüssel |
| `Conflict` | Konfliktwerte eines Feldes (mehrere gleichzeitige Werte mit kausalen Dots) |
| `Tombstone` | Löschmarkierung eines Items zur Konfliktvermeidung bei Offline-Geräten |

IDs für Vault, Item, Gerät und Anhang sind zufällige 128-Bit-Werte ohne sprechende Bestandteile. Namen, URLs, Benutzernamen und Notizen sind verschlüsselte Inhalte, keine IDs oder Metadaten.

### 4.2 Item-Typen für v1.0

- **Login:** Benutzername, Passwort, URLs, TOTP, Passkeys, Custom Fields, Notiz, Passwort-Historie, Favorit.
- **Sichere Notiz**
- **Karte**
- **Identität**
- **Passkey** als Bestandteil eines Login-Items (ein oder mehrere Credentials) mit RP-ID, Credential-ID, User Handle, Benutzername, Algorithmus, Private Key, Sign-Counter, Transports, AAGUID, Backup-Flags, Zeitstempel.

Später denkbar: SSH-Keys, API-Tokens, Datei-Anhänge als eigenständige Item-Typen.

### 4.3 Verschlüsselung und Sichtbarkeit

- Der Item-Record-Header enthält nur, was Sync und Krypto benötigen: Format, Suite, Vault-ID, Item-ID, Epoch, Record-Typ, kausale Metadaten, State-Digest, gewrappten Item-Key, Nonce, Geräte-ID und Signatur.
- Der gesamte fachliche Inhalt (Name, Felder, Notizen, TOTP-Secret, Passkey-Private-Key, Anhangs-Metadaten) liegt im verschlüsselten Payload.
- Die Suche erfolgt ausschließlich im Speicher nach dem Entsperren. Es gibt keinen persistenten Klartext-Suchindex.
- SQLite speichert im Wesentlichen verschlüsselte Records, Schlüssel-Wraps, Sync-Metadaten und lokale Einstellungen. Metadaten wie Anzahl und ungefähre Größe von Items bleiben lokal sichtbar und werden nicht an Dritte gesendet.

### 4.4 Kausale Metadaten und Konflikte

Safeky verwendet ein staatbasiertes Merge-Modell mit Multi-Value-Registern pro Feld und kausalen Kontexten (Version Vectors). Es gibt kein globales Operationslog und keine zentrale Reihenfolge. Details stehen in [`sync-protocol.md`](sync-protocol.md).

Kurz:

- Gleichzeitige Änderungen am selben Feld führen zu mehreren Werten, nicht zu stillem Überschreiben.
- Der Nutzer löst Konflikte in der UI auf; die Auflösung erzeugt eine neue, dominante Version.
- Löschungen sind Tombstones und werden erst entfernt, wenn alle aktiven Geräte sie übernommen haben (oder ein vollständiger Resync erfolgt).

## 5. Kryptografie und Schlüssel

Die vollständige Spezifikation steht in [`crypto-spec.md`](crypto-spec.md). Die Architektur verwendet:

- **Master-Passphrase → Argon2id → KEK** (gerätelokal, mit eigenem Salt und Parametern).
- **Root-Key** (vaultweit, zufällig): mit der KEK gewrappt; zusätzlich per Recovery-Code und beim Pairing per hybridem KEM an neue Geräte übertragbar.
- **Vault-Key** (Epoche): mit dem Root-Key gewrappt; wrappt Item- und Attachment-Keys.
- **Item-Key / Attachment-Key:** zufällig pro Item bzw. Anhang; Inhalte mit XChaCha20-Poly1305.
- **Geräte-Identität:** hybrides Signatur-Schlüsselpaar (Ed25519 + ML-DSA-65) und hybrides KEM-Schlüsselpaar (X25519 + ML-KEM-768).
- **Hybrides KEM:** X25519 + ML-KEM-768 für Pairing, Schlüsseltransfer und Schlüsselrotation.
- **Hybrides Signaturverfahren:** Ed25519 + ML-DSA-65 für Geräte, Sync-Records, Snapshots und Geräteliste.

Wichtig:

- **Gerätewiderruf rotiert Root-Key, Vault-Key und alle Item-/Attachment-Keys** und verschlüsselt die Inhalte neu. Ein entferntes Gerät kennt den alten Root-Key; nur eine vollständige Rotation verhindert das Entschlüsseln künftiger Daten.
- **Passphrase-Wechsel** erzeugt neue Argon2id-Parameter/Salt und wrappt den Root-Key neu; die Daten selbst müssen nicht neu verschlüsselt werden.
- **Passkeys** bleiben klassische WebAuthn-Credentials (ES256/EdDSA/RS256); der Vault schützt sie PQ-hybrid, die WebAuthn-Signatur selbst ist heute nicht PQ.

## 6. P2P-Synchronisation

Kurzfassung; Details in [`sync-protocol.md`](sync-protocol.md):

1. Gepaarte Geräte verbinden sich per QUIC (LAN direkt; Internet mit Hole Punching, Relay nur als Fallback).
2. Sie tauschen verschlüsselte Item-Zusammenfassungen mit State-Digests aus.
3. Nur unterschiedliche Items und fehlende Anhänge werden übertragen.
4. Jeder Record wird signiert, verifiziert, entschlüsselt und feldweise gemergt.
5. Der Vorgang wiederholt sich, bis beide Seiten denselben Stand haben; lokale Änderungen während des Syncs werden in der nächsten Runde berücksichtigt.

Der Transport ist `iroh` 1.7 (ADR-0005) und wird hinter einer `SyncTransport`-Abstraktion gekapselt. In Produktion kommt ein eigenes Preset ohne `N0`-Abhängigkeiten zum Einsatz: konfigurierte/selfhosted Relays, direkte Adressen und LAN-Discovery, keine öffentlichen n0-Relays oder n0-DNS/Pkarr-Lookups als Standard.

## 7. Import und Export

- Importeure wandeln Fremdformate in das kanonische Datenmodell um. Der Import läuft in einer lokalen Staging-Struktur mit Vorschau, Konfliktbericht und expliziter Bestätigung.
- P0-Formate: Safeky-Backup, Bitwarden JSON/CSV, 1Password 1PUX/CSV, KeePass KDBX 3.1/4 (Passwort + optionales Keyfile), LastPass CSV, Browser-CSV, generisches CSV.
- Der verschlüsselte `.safeky`-Container ist das primäre Backup- und Transferformat. Klartext-Exporte sind ausdrücklich sekundär und erfordern erneute Authentifizierung.
- Details und Mapping-Tabellen folgen in `import-export.md` (M2).

## 8. Offene Architekturfragen

Diese Fragen werden in M0/M1 entschieden und, wo nötig, als ADR festgehalten:

1. **iroh-Produktions-Preset:** Konfiguration von Relays, LAN-Discovery, direkten Adressen und Vermeidung von n0-DNS/Pkarr; Relay-URL in der Pairing-Einladung.
2. **Relay-Strategie:** Standard-Relay, Selfhosting, Konfiguration über Pairing-Einladungen, Umgang mit Metadaten.
3. **Tauri-MSIX:** Wie wird die Windows-App paketiert, sodass der Passkey-Provider sie akzeptiert?
4. **macOS-Provider:** Wie wird die Swift-App-Extension mit dem Tauri-Bundle gebündelt, signiert und notarisiert?
5. **UI-Framework:** React, Svelte oder eine andere TypeScript-Lösung für die Tauri-UI.
6. **Statusmodell für Geräte:** Konkrete Regeln für gleichzeitige Hinzufügungen/Widerrufe und Epochen-Konflikte.
7. **Briefkasten:** Ob und in welcher Form asynchrones Sync nach v1.0 angeboten wird.

## 9. Verwandte Dokumente

- [`ROADMAP.md`](ROADMAP.md)
- [`crypto-spec.md`](crypto-spec.md)
- [`sync-protocol.md`](sync-protocol.md)
- [`threat-model.md`](threat-model.md)
- [`adr/README.md`](adr/README.md)
