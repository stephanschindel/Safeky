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

## Vorgeschlagene nächste ADRs

Diese Entscheidungen sind noch offen und werden in M0 getroffen:

| Thema | Bezug |
|---|---|
| Konkretes Merge-Modell und Konflikt-UI | [`sync-protocol.md`](../sync-protocol.md), [`safeky-sync`](../../crates/safeky-sync/src/lib.rs) |
| Paarungsprotokoll und QR-/Dateiformate | [`sync-protocol.md`](../sync-protocol.md) |
| Relay-Strategie und Selfhosting | M0, M3 |
| Kanonische Serialisierung (deterministisches CBOR) | [`ARCHITECTURE.md`](../ARCHITECTURE.md), [`crypto-spec.md`](../crypto-spec.md) |
| Tauri-MSIX-Paketierung und macOS-App-Extension | M0-Spike, M6 |
| Produktions-Preset für iroh (Relay-/Discovery-Konfiguration ohne n0-Abhängigkeit) | [`0005`](0005-p2p-transport-iroh.md), M3 |
| Umgang mit asynchronem Sync („Briefkasten“) | Post-1.0 |
| Audit-Partner und Budget | M7 |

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
