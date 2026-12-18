<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Beiträge zu Safeky

Danke für dein Interesse an Safeky. Das Projekt befindet sich in der Planungsphase. In dieser Phase sind vor allem Beiträge zu Dokumentation, Bedrohungsmodell, Spezifikation und Testfällen hilfreich.

## Lizenz und Developer Certificate of Origin

- Alle Beiträge werden unter der **GPL-3.0-or-later** eingereicht.
- Es gibt derzeit **kein CLA** (Contributor License Agreement). Stattdessen gilt der [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/).
- Jeder Commit muss mit `Signed-off-by` eingereicht werden:

  ```text
  git commit -s -m "docs: ..."
  ```

- Neue Dateien erhalten nach Möglichkeit einen SPDX-Kopf, zum Beispiel:

  ```rust
  // SPDX-License-Identifier: GPL-3.0-or-later
  ```

  ```markdown
  <!-- SPDX-License-Identifier: GPL-3.0-or-later -->
  ```

- Mit dem Sign-off bestätigst du, dass du den Beitrag unter der genannten Lizenz einreichen darfst.

## Sprache und Stil

- Die Dokumentation wird zunächst auf Deutsch geführt; Code, Bezeichner und Commit-Präfixe können englisch sein.
- Fachbegriffe (z. B. „Vault“, „Item“, „Pairing“) werden einheitlich verwendet und bei Bedarf im Dokument erklärt.
- Sicherheitsaussagen müssen klar zwischen „verhindert“, „erkennt“ und „erschwert“ unterscheiden.
- Keine echten Passwörter, Schlüssel, Tokens oder Vault-Daten in Commits, Issues, Screenshots oder Testdateien.

## Architekturentscheidungen

Größere technische oder produktbezogene Entscheidungen werden als **Architecture Decision Record (ADR)** in [`docs/adr/`](docs/adr/README.md) festgehalten:

1. Neues ADR anhand der Vorlage anlegen und fortlaufend nummerieren.
2. Status auf `Proposed` setzen.
3. Kontext, Entscheidung, Konsequenzen und Alternativen beschreiben.
4. Nach Review und Zustimmung auf `Accepted` setzen.

Bereits akzeptierte ADRs werden nicht stillschweigend geändert. Eine Ablösung erfolgt durch ein neues ADR, das auf das alte verweist.

## Änderungen an sicherheitskritischer Dokumentation

Besonders sorgfältig zu behandeln sind:

- `docs/crypto-spec.md`
- `docs/sync-protocol.md`
- `docs/threat-model.md`
- die Sicherheitsabschnitte der Roadmap

Änderungen daran sollten begründet werden und – wo möglich – auf Normen, Papers oder etablierte Implementierungen verweisen. Entwürfe sind ausdrücklich als Entwurf zu kennzeichnen, bis sie ein Review durchlaufen haben.

## Sicherheitslücken

Sicherheitslücken **niemals** in öffentlichen Issues, Pull Requests oder Diskussionen melden. Bitte den Ablauf in [`SECURITY.md`](SECURITY.md) befolgen.

## Pull Requests

- Klein und fokussiert halten; eine Änderung pro Pull Request.
- Bei Dokumentationsänderungen die betroffenen Querverweise prüfen.
- Bei Code-Beiträgen (ab Beginn der Implementierung) sind Tests, Formatierung und Lizenzprüfungen Teil der CI.
- Beiträge dürfen keine nicht deklarierten Fremdinhalte oder KI-generierten Inhalte ohne ausreichende Prüfung enthalten.

## Commit-Nachrichten

Wir orientieren uns an gängigen Präfixen, ohne einen starren Standard zu erzwingen:

```text
docs: ...
feat: ...
fix: ...
refactor: ...
test: ...
chore: ...
```

## Verhalten

Das Miteinander ist von Respekt, konstruktiver Kritik und Geduld geprägt. Sicherheitsforschung und verantwortungsvolle Offenlegung sind willkommen.
