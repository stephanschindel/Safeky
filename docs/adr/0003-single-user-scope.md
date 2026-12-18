<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0003: Persönlicher Vault für einen Eigentümer

- **Status:** Accepted
- **Datum:** 2026-12-18
- **Entscheidung:** v1.0 ist ein persönlicher Passwort-Manager für genau einen Eigentümer mit mehreren Geräten. Teilen, Teams und Organisationen sind ausgeschlossen.

## Kontext

Ursprünglich sollte Safeky Funktionen wie Bitwarden erhalten, einschließlich Synchronisation und möglicherweise späterer Freigaben. Der Projektumfang wurde auf einen persönlichen Vault eines einzelnen Nutzers begrenzt. Open Source und ein realistischer, qualitativ hochwertiger Umfang haben Vorrang vor Enterprise-Funktionen.

## Entscheidung

1. **Ein Eigentümer, ein persönlicher Vault.** Das Datenmodell darf intern mehrere Vaults unterstützen, die v1.0-UI fokussiert aber einen persönlichen Vault.
2. **Mehrere Geräte** desselben Eigentümers werden per P2P gepaart. Es gibt keine Einladungen zu gemeinsamen Vaults und keine Rollen.
3. **Kein Account-System, kein Server, keine Schlüsselverzeichnis-/Sharing-Protokolle.** Die Schlüsselhierarchie wird nicht für das Verpacken von Item-Keys an Dritte ausgelegt.
4. **Keine Enterprise-Funktionen** wie SSO, SCIM, Richtlinienverwaltung, Audit-Log oder Notfallzugriff in v1.0.
5. Eine spätere iOS-App ist möglich, aber nicht Teil von v1.0. Teilen/Teams wären ein neues Produkt und würden neue ADRs sowie eine Überarbeitung der Schlüsselhierarchie erfordern.

## Konsequenzen

### Positiv

- Deutlich kleinerer Scope und weniger Angriffsfläche.
- Kein Schlüsselverzeichnis, keine Identitätsprüfung Dritter und keine Berechtigungsmodelle nötig.
- Einfachere Schlüsselhierarchie und verständlichere Bedrohungsanalyse.
- Fokus auf Passwörter, Passkeys, TOTP, P2P-Sync und Import/Export.

### Negativ / Risiken

- Kein Teilen mit Familie oder Team; Nutzer müssen dafür ein anderes Produkt verwenden.
- Eine spätere Erweiterung auf Sharing wäre keine kleine Ergänzung, sondern eine neue Schlüssel- und Protokollarchitektur.
- Kein zentraler Wiederherstellungsdienst; Recovery-Code und Backups sind Pflicht.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Bitwarden-ähnlicher Funktionsumfang inkl. Organisationen | Zu groß für den angestrebten Umfang; Sharing ist sicherheitskritisch und aufwendig |
| Multi-User auf einem Gerät | Kein Bedarf für den persönlichen Scope; zusätzliche UI- und Datenschutzfragen |
| Sharing nur für einzelne Items | Benötigt dennoch Key-Directory, Identitätsprüfung, Widerruf und Konfliktbehandlung für Mitglieder |

## Referenzen

- [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- [`../crypto-spec.md`](../crypto-spec.md)
- [`../ROADMAP.md`](../ROADMAP.md)
