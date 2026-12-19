<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Backup- und Restore-Drill (Alpha)

- **Status:** Entwurf (M2), automatisiertes Drill-Protokoll umgesetzt
- **Stand:** 19. Dezember 2026
- **Bezug:** [`ROADMAP.md`](ROADMAP.md), [`vault-format.md`](vault-format.md), [`../apps/desktop/README.md`](../apps/desktop/README.md)

Backups sind der einzige Schutz gegen den Verlust aller Geräte. Dieser Drill
prüft regelmäßig, dass ein verschlüsseltes `.safeky`-Backup vollständig,
entsperrbar und auf einem frischen Gerät wiederherstellbar ist – einschließlich
Ordnerhierarchie, Passkeys, TOTP und Anhängen.

## Automatisierter Alpha-Drill

Der Drill ist als Rust-Test im Desktop-Backend hinterlegt:

```powershell
cd apps/desktop/src-tauri
cargo test backup_restore_drill_with_folders_attachments_and_merge
```

Der Test `backup_restore_drill_with_folders_attachments_and_merge` in
[`apps/desktop/src-tauri/src/backend.rs`](../apps/desktop/src-tauri/src/backend.rs)
durchläuft auf einem temporären Datenverzeichnis:

1. Vault mit Produktions-Argon2-Parametern anlegen, verschachtelte Ordner
   (`Work` → `Child`), Login mit TOTP, Passkey und binärem Anhang anlegen.
2. Verschlüsseltes Backup als `.safeky` exportieren; Item- und Ordneranzahl im
   Backup-Header-Bericht prüfen.
3. Backup auf einem frischen Gerät (neuer App-Zustand) mit der Backup-Passphrase
   wiederherstellen; Ordnerhierarchie, Item-Felder, TOTP, Passkey-Metadaten und
   Anhang-Referenz prüfen und den Anhang bytegenau herunterladen.
4. Backup auf einem weiteren frischen Gerät ausschließlich mit dem
   Recovery-Code wiederherstellen und den Anhang erneut bytegenau prüfen.
5. Backup in einen bestehenden, unabhängigen Vault mergen; dabei werden Ordner,
   Item, Passkey und referenzierter Anhang übernommen und der Anhang bytegenau
   verglichen.

Ergebnis vom 19. Dezember 2026 (Windows 11, Build 26200): **bestanden**.

## Manueller Drill vor Beta/Release Candidate

Der automatisierte Test ersetzt keine echte Geräte-/Dateisystemprüfung. Vor
einem Beta- oder Release-Candidate-Build zusätzlich manuell auf mindestens zwei
Plattformen durchführen und Ergebnis mit Datum dokumentieren:

1. Vault mit mehreren Ordnern, Login, Notiz, Karte, Identität, TOTP, Passkey
   und mindestens einem Anhang (auch eine Binärdatei) anlegen.
2. Backup über „Verschlüsseltes Backup speichern…“ auf ein getrennt
   aufbewahrtes Ziel schreiben (anderes Laufwerk/Wechseldatenträger oder vom
   Nutzer gewählter Cloud-Sync-Ordner; kein Safeky-Cloudspeicher).
3. Auf einem zweiten Gerät oder nach vollständigem Entfernen des lokalen
   Datenverzeichnisses mit Backup-Passphrase wiederherstellen und alle Inhalte
   inklusive Anhang-Download stichprobenartig prüfen.
4. Wiederherstellung mit dem Recovery-Code in einem zweiten leeren Profil
   prüfen.
5. Backup in einen bestehenden Vault zusammenführen (Vorschau, Dubletten,
   Konfliktbericht) und sicherstellen, dass bestehende Einträge nicht
   überschrieben werden.
6. Falsche Backup-Passphrase und falscher Recovery-Code müssen fehlschlagen und
   den Vault gesperrt lassen.
7. Backup-Datei und Passphrase/Recovery-Code getrennt aufbewahren; Klartext-
   Exporte nach dem Umzug sicher löschen.

## Grenzen

- Das Backup enthält keinen Sync-Store und keine Geräteliste; bei
  inkompatiblen Schlüsseln wird der lokale Sync-Store neu aufgebaut.
- Wiederhergestellte Geräte müssen bei Bedarf neu gepaart bzw. über die
  Geräteliste synchronisiert werden.
- Ein Backup an einem kompromittierten Ziel oder in einem Cloud-Sync-Ordner
  schützt nicht vor Löschung oder Diebstahl.
- Ohne Passphrase, Recovery-Code oder Backup ist der Vault nicht
  wiederherstellbar; es gibt kein Konto und keinen Passwort-Reset.
