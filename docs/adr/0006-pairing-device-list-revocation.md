<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0006: Pairing, Geräteliste, Widerruf und Epochenregeln

- **Status:** Accepted
- **Datum:** 18. Dezember 2026
- **Entscheidung:** Das in M3 implementierte Pairing- und Widerrufsprotokoll wird als verbindlicher Entwurf v0.2 festgeschrieben: signierte, zeitlich begrenzte Pairing-Angebote mit SAS und einmaligem Pairing-Bundle, eine monotone signierte Geräteliste als Trust Anchor und Epochenwechsel per hybridem KEM-Key-Grant an aktive Geräte.

## Kontext

`docs/sync-protocol.md` ließ in M0 die konkreten Pairing-Formate, die Geräteliste als CRDT, die Epochen-Kollision und den Widerrufsablauf offen. In M3 wurden die Protokolle in `safeky-p2p` und `safeky-p2p-iroh` implementiert und mit Unit-, Integrations- und Transporttests abgesichert. Für ein sicheres, nachvollziehbares Verhalten müssen die getroffenen Detailentscheidungen festgehalten werden.

## Entscheidung

### Pairing

1. **Angebot (`PairingOffer`):** Kanonisches CBOR mit Format `safeky-pairing-offer-v1`, öffentlicher hybrider Geräteidentität, 16-Byte-Nonce, Anzeigename, Ablaufzeit (`expires_at`, Unix-Sekunden; Standard-TTL 600 s) und optionalen Relay-URLs (`relay_hints`, max. 8, nur `http(s)://`). Das Angebot ist von der Geräteidentität hybrid signiert.
2. **Transkript und SAS:** Der Transkript-Hash bindet beide Angebote (Inviter zuerst) kanonisch. Der 8-stellige SAS wird aus `SHA-512("safeky/v1/pairing-sas" || Transkript)` abgeleitet und auf beiden Geräten angezeigt. Beide Geräte müssen ihn lokal bestätigen; der Inviter gibt das Bundle erst nach eigener Bestätigung frei.
3. **Pairing-Bundle:** Der Inviter trägt das neue Gerät in die Geräteliste ein (neue Revision, von ihm signiert) und erstellt das Bundle mit inviter-/joiner-Angebot, Geräteliste, hybridem KEM-Ciphertext an den Joiner und AEAD-verschlüsselten Geheimnissen (`vault_id`, `epoch`, `root_key`, `vault_key`). Die AEAD-AAD bindet Pairing-Transkript und Digest der Geräteliste. Das gesamte Bundle ist zusätzlich vom Inviter hybrid signiert. Einladungen sind einmalig verwendbar; nach Auslieferung wird die Sitzung verworfen.
4. **Transport:** Über iroh ALPN `safeky-pair/1` werden zunächst das Joiner-Angebot und das Inviter-Angebot ausgetauscht (Pairing-Status, SAS), danach wird das freigegebene Bundle abgeholt. Die Einladung wird als Textdatei/QR-fähiger Block (`safeky-invite-v1`, Angebot als Hex, Endpoint-ID und Adress-/Relay-Hinweise) kodiert.

### Geräteliste

5. Die Geräteliste ist kanonisches CBOR (`safeky-device-list-v1`) mit `vault_id`, monotoner `revision`, ausstellendem Gerät (`issuer`), Einträgen (öffentliche Identität, Name, Status `active`/`revoked`, `added_revision`, optional `revoked_revision`) und hybrider Signatur des Ausstellers. Die lokale Geräteliste ist der einzige Trust Anchor; es gibt keine separate Peer-Registrierung mehr.
6. **Update-Regeln:** Eine neuere Liste muss von einem Gerät signiert sein, das in der bisher akzeptierten Liste aktiv war. Bestehende Einträge sind unveränderlich außer `active → revoked` (mit `revoked_revision` innerhalb des Revisionsbereichs). Geräte dürfen nicht entfernt oder reaktiviert werden. Neue Einträge müssen im Revisionsbereich hinzugefügt worden sein; Widerrufe sind monoton. Listen mit gleicher Revision, aber unterschiedlichem Digest werden als Fork abgelehnt. Die letzte aktive Vorrichtung kann nicht widerrufen werden; Selbst-Widerruf ist abzulehnen.
7. Die Geräteliste wird bei jedem Sync mit übertragen; eine ältere empfangene Liste wird ignoriert, eine neuere nur nach Prüfung der Update-Regeln übernommen. Stale Listen dürfen lokal nicht akzeptiert werden.

### Widerruf und Epochenwechsel

8. Der Widerruf auf einem entsperrten Gerät erzeugt eine neue Geräteliste, erhöht die Epoche um 1 und rotiert RootKey, VaultKey sowie alle ItemKeys (im Vault: `rotate_keys` + erneutes Versiegeln). Der Recovery-Code wird mit dem neuen RootKey neu gewrappt; dafür sind lokale Passphrase und Recovery-Code erforderlich.
9. **Key-Grant (`EpochKeyGrant`):** Der neue RootKey und VaultKey werden pro verbleibendem aktiven Gerät mit hybridem KEM gewrappt. Die AAD/der KEM-Kontext bindet `vault_id`, neue Epoche, Sender, Empfänger und den Digest der neuen Geräteliste. Der Grant ist vom Sender hybrid signiert.
10. **Stale aktive Geräte:** Ein aktives Gerät mit älterer Epoche erhält bei der nächsten Begegnung Geräteliste, Key-Grant und einen Snapshot der neuen Epoche. Es übernimmt Liste und Schlüssel nur nach Prüfung von Signatur, Listenbindung und aktiver Mitgliedschaft; sein alter Epochenzustand wird nicht mit der neuen Epoche gemergt. Bei jedem Fehler wird der Vorgang vollständig zurückgerollt (atomar im Speicher).
11. **Widerrufene Geräte:** Sie werden vom aktiven Gerät abgelehnt (nicht mehr in der aktiven Geräteliste) und können keine Bundles der neuen Epoche entschlüsseln. Ehrliche Grenze: Bereits heruntergeladene alte Daten und Schlüssel auf dem widerrufenen Gerät bleiben dort; Widerruf schützt nur zukünftige Daten.
12. **Epochen-Kollision:** Gleichzeitig erzeugte Epochen mit derselben Nummer werden in v1.0 nicht automatisch verhandelt. Jeder Epochenwechsel ist an eine signierte Geräteliste und einen Grant gebunden; widersprüchliche Rotationen werden erkannt (Listen-Fork bzw. Grant-/Digest-Fehler) und erfordern eine manuelle Wiederherstellung aus einem Backup. Eine automatische Konfliktregel bleibt eine offene Frage für die Protokollprüfung.

### Item-Abbildung

13. `safeky-model::Item`-Felder und typspezifische Unterfelder (`login.*`, `card.*`, `identity.*`) werden als eigene Multi-Value-Register geführt. Optionale Felder werden als `Null` abgebildet, damit das Entfernen ein kausales Update ist; beim Rekonstruieren werden `Null`-Felder ausgelassen. `updated_at` wird als unkritisches Metadatum deterministisch über den größten Zeitstempel gemergt, alle anderen Felder und der Lifecycle (`active`/`deleted`) bleiben konfliktfähig. `item_model` liefert bei ungelösten Konflikten einen Konfliktfehler; `resolve_field`, `restore_item` und `delete_item` erzeugen dominante lokale Dots.
14. Tombstones werden erst entfernt, wenn alle anderen aktiven Geräte den kausalen Kontext des Tombstones nachweislich gesehen haben (`prune_tombstones`).

## Konsequenzen

### Positiv

- Klare, testbare Vertrauensgrenze: nur aktive Geräte der signierten Liste dürfen syncen; Widerruf wirkt kryptografisch durch neue Epoche.
- Einmalige, zeitlich begrenzte Einladungen mit SAS-Schutz gegen Man-in-the-Middle beim Schlüsselaustausch.
- Atomarer Rollback verhindert halb übernommene Epochenwechsel; 3-Geräte-Offline-Edits, Löschungen, Konflikte und Widerruf sind getestet.
- Item-Integration nutzt das kanonische Modell statt generischer Felder.

### Negativ / Risiken

- Ein widerrufenes Gerät kann alte, bereits heruntergeladene Daten behalten; das ist dokumentiert und durch neue Schlüssel für zukünftige Daten begrenzt.
- Die Rotation benötigt Passphrase und Recovery-Code lokal, damit beide Root-Wraps gültig bleiben. Geräte ohne Recovery-Code können den Vault nach Rotation nicht wiederherstellen.
- Epochen-Kollisionen werden nur erkannt, nicht automatisch aufgelöst.
- Die Geräteliste kennt keinen gleichzeitigen Merge mehrerer unabhängiger Änderungen; parallele Pairing-/Widerrufsaktionen auf verschiedenen Geräten erzeugen einen Fork, der manuell aufgelöst werden muss.
- Kryptografie und Protokoll sind weiterhin Entwurf und nicht extern auditiert.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Geräteliste als vollständiger CRDT mit mehreren gleichzeitigen Herausgebern | Deutlich komplexer (Kollisionsauflösung, Widerrufssemantik); für einen persönlichen Vault mit seltenen Geräteänderungen reicht eine monotone signierte Revision mit Fork-Erkennung. |
| Widerruf ohne Epochenrotation nur über Liste | Ein widerrufenes Gerät mit altem VaultKey könnte weiter neue Sync-Records entschlüsseln; kryptografische Wirkung fehlt. |
| Pairing-Bundle ohne Signatur/Listenbindung | Ermöglicht Manipulation der Schlüsselübergabe oder Verwechslung der Geräteliste; Signaturen und AAD-Bindung sind notwendig. |
| Getrennte Peer-Registrierung neben der Geräteliste | Zwei Wahrheitsquellen erschweren Widerruf und laden zu Inkonsistenzen ein. |

## Referenzen

- [`../sync-protocol.md`](../sync-protocol.md)
- [`0005-p2p-transport-iroh.md`](0005-p2p-transport-iroh.md)
- [`../../crates/safeky-p2p/src/lib.rs`](../../crates/safeky-p2p/src/lib.rs)
- [`../../crates/safeky-p2p/src/device.rs`](../../crates/safeky-p2p/src/device.rs)
- [`../../crates/safeky-p2p-iroh/src/lib.rs`](../../crates/safeky-p2p-iroh/src/lib.rs)
