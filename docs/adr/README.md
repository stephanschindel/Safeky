<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Architecture Decision Records (ADRs)

ADRs halten wichtige technische und organisatorische Entscheidungen nachvollziehbar fest. Sie beschreiben den Kontext, die Entscheidung, Konsequenzen und verworfene Alternativen.

## Index

| ADR | Titel | Status | Datum |
|---|---|---|---|
| [0001](0001-p2p-sync.md) | P2P-Synchronisation ohne zentralen Server | Accepted | 2026-12-18 |
| [0002](0002-tauri-desktop.md) | Tauri 2 als Desktop-Framework | Accepted | 2026-12-18 |
| [0003](0003-single-user-scope.md) | Persönlicher Vault für einen Eigentümer | Accepted | 2026-12-18 |
| [0004](0004-gpl-3.0-or-later.md) | Lizenz GPL-3.0-or-later | Accepted | 2026-12-18 |
| [0005](0005-p2p-transport-iroh.md) | P2P-Transport mit iroh | Accepted | 2026-12-18 |
| [0006](0006-pairing-device-list-revocation.md) | Pairing, Geräteliste, Widerruf und Epochenregeln | Accepted | 2026-12-18 |
| [0007](0007-relay-discovery-strategy.md) | Relay- und Discovery-Strategie ohne n0-Abhängigkeit | Accepted | 2026-12-18 |
| [0008](0008-internal-format-freeze.md) | Interner Format-Freeze für Safeky v1 | Accepted | 2026-12-19 |
| [0009](0009-native-passkey-provider.md) | Native Passkey-Provider (Windows-Plugin und macOS-Extension) | Accepted | 2026-12-20 |

## Vorgeschlagene nächste ADRs

Diese Entscheidungen sind noch offen und werden in M0 getroffen:

| Thema | Bezug |
|---|---|
| Merge-Modell und Konflikt-UI | Merge-Logik implementiert/getestet ([`sync-protocol.md`](../sync-protocol.md), [`safeky-sync`](../../crates/safeky-sync/src/lib.rs)); Ordner-Konflikt-UI noch offen |
| Kanonische Serialisierung (deterministisches CBOR) | implementiert und mit ADR-0008 eingefroren ([`vault-format.md`](../vault-format.md)) |
| Tauri-MSIX-Paketierung und macOS-App-Extension | in M6 umgesetzt (ADR-0009); Signierung/Notarisierung und OS-Testmatrix offen |
| Umgang mit asynchronem Sync („Briefkasten“) | Post-1.0 |
| Audit-Partner und Budget | Entfällt: kein externes Audit (Entscheidung 19.12.2026), interne/KI-gestützte Prüfung; siehe [`reviews/2026-12-19-internal-deep-review.md`](../reviews/2026-12-19-internal-deep-review.md) |

## Format

Jedes ADR enthält:

- **Status:** `Proposed`, `Accepted`, `Superseded` oder `Deprecated`
- **Datum:** Datum der Entscheidung (ISO 8601)
- **Kontext:** Problem, Rahmenbedingungen, Risiken
- **Entscheidung:** Was wird entschieden?
- **Konsequenzen:** Positive und negative Folgen, Folgearbeiten
- **Alternativen:** Was wurde geprüft und warum verworfen?
- **Referenzen:** Verwandte Dokumente, Issues, Spikes

Neue ADRs verwenden [`template.md`](template.md) und werden fortlaufend nummeriert. Eine einmal akzeptierte Entscheidung wird nicht stillschweigend geändert; sie wird durch ein neues ADR abgelöst, das das alte referenziert.
