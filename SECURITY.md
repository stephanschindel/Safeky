<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Sicherheitsrichtlinie

Safeky befindet sich in der Planungsphase. Es gibt noch keine veröffentlichten Versionen und keinen ausführbaren Code.

## Unterstützte Versionen

| Version | Unterstützt | Hinweis |
|---|---|---|
| Planung / Voralpha | Nein | Noch keine Sicherheitszusagen |
| v1.0 und später | Wird hier ergänzt | Erst nach externem Audit und Release |

## Sicherheitslücken melden

Bitte melde Sicherheitslücken **nicht** über öffentliche GitHub-Issues, Pull Requests oder Diskussionen.

Bevor das öffentliche Repository eingerichtet ist, gilt:

- Keine echten Geheimnisse, Vault-Dateien oder personenbezogenen Daten in Meldungen aufnehmen.
- Sicherheitsrelevante Entwurfsfehler in den Dokumenten können zunächst vertraulich an die Maintainer:innen kommuniziert werden, sobald ein Kontaktkanal eingerichtet ist.

Vor dem ersten öffentlichen Release wird ein privater Meldeweg eingerichtet:

- **GitHub Security Advisories** im öffentlichen Repository (bevorzugt).
- Ein dediziertes Security-Postfach mit Veröffentlichung des Schlüsselmaterials, falls erforderlich.
- Ein PGP- oder Age-Schlüssel für verschlüsselte Meldungen, falls gewünscht.

> TODO vor öffentlichem Release: Repository-URL, Security-Advisories-Kanal und ggf. E-Mail-Adresse ergänzen.

## Was eine gute Meldung enthalten sollte

- Betroffene Komponente und Version bzw. Commit.
- Betriebssystem, Architektur und Installationsweg.
- Beschreibung des Angriffs oder Fehlers.
- Reproduktionsschritte mit **synthetischen** Testdaten.
- Mögliche Auswirkungen und eine Einschätzung der Schwere.
- Falls vorhanden: Proof of Concept ohne echte Secrets.

## Unser Umgang mit Meldungen

- Eingang wird zeitnah bestätigt, sobald der Kanal offiziell eingerichtet ist.
- Wir prüfen die Meldung, halten dich über den Fortschritt auf dem Laufenden und stimmen eine Veröffentlichung ab.
- Es gibt derzeit kein Bug-Bounty-Programm und keine finanziellen Zusagen.
- Nach der Behebung werden wir – mit deiner Zustimmung – die Meldung und die Fix-Version dokumentieren.

## Umfang

Zum Sicherheitsumfang gehören insbesondere:

- Kryptografie, Schlüsselableitung, Schlüsselwrapping und Schlüsselrotation.
- Vault-Format, Serialisierung und lokale Speicherung.
- P2P-Paarung, Sync-Protokoll, Merge-Logik und Relay-Anbindung.
- Browser-Extensions, Native Messaging, Autofill und Passkey-Provider.
- Importeure für fremde Formate.
- Build-, Signierungs- und Update-Prozesse.

Nicht zum Umfang gehören typischerweise:

- Ein bereits entsperrtes Gerät, auf dem Schadsoftware mit denselben Rechten wie Safeky läuft.
- Verlust von Daten, wenn weder Recovery-Code noch Backup noch ein weiteres Gerät existieren.
- Angriffe, die ausschließlich auf einem kompromittierten Betriebssystem oder Browser basieren, ohne Safeky-spezifische Schwachstelle.

## Offenlegung

Wir streben eine koordinierte Offenlegung an. Bitte gib uns ausreichend Zeit zur Behebung, bevor Details veröffentlicht werden. Eine formale Frist und ein Safe-Harbor-Text werden vor dem ersten Release ergänzt.
