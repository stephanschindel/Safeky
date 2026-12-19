<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – P2P-Sync-Protokoll v1 (intern eingefroren)

- **Status:** Protokoll v1 – **intern eingefroren** am 19. Dezember 2026 ([ADR-0008](adr/0008-internal-format-freeze.md)); Kern und Transport in M3 implementiert, interne Review-Findings adressiert, interne Tiefenprüfung erfolgt; externes Audit bewusst nicht beauftragt (Restrisiko dokumentiert in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md))
- **Stand:** 19. Dezember 2026
- **Bezug:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crypto-spec.md`](crypto-spec.md), [`ROADMAP.md`](ROADMAP.md), [`ADR-0006`](adr/0006-pairing-device-list-revocation.md), [`ADR-0007`](adr/0007-relay-discovery-strategy.md), [`ADR-0008`](adr/0008-internal-format-freeze.md)

Dieses Dokument beschreibt das Sync- und Pairing-Protokoll für die direkte P2P-Synchronisation zwischen gepaarten Geräten. Die Wire-Formate und CBOR-Schemata v1 (`safeky-pairing-offer-v1`, `safeky-invite-v1`, `safeky-device-list-v1`, `PairingBundle`, `EpochKeyGrant`, Sync-Bundle/Item-/Folder-/Attachment-Records, Frame-Kodierung, ALPNs `safeky-sync/1`/`safeky-pair/1`, SQLite-Sync-Store v3) sind mit [ADR-0008](adr/0008-internal-format-freeze.md) intern eingefroren; Änderungen an Bytes, Feldern, AADs oder Labels erfordern eine neue Protokoll-/Formatversion. Konfiguration, UI-Texte und noch offene Performance-/Feldthemen (§ 10) sind nicht Teil des Freeze.

## 1. Ziele und Nicht-Ziele

### Ziele

- Synchronisation zwischen Desktop- und Android-Geräten ohne zentralen Server.
- Verlustfreie Behandlung gleichzeitiger Offline-Änderungen; keine stillen Überschreibungen von Geheimnissen.
- Sicherheit gegen manipulierte oder wiederholte Nachrichten; Widerruf eines Geräts mit kryptografischer Wirkung für zukünftige Daten.
- Funktionieren im LAN und – mit NAT-Traversal und Relay-Fallback – über das Internet.
- Idempotente, unterbrechbare Synchronisation.

### Nicht-Ziele

- Kein Echtzeit-Sync und kein asynchroner Briefkasten in v1.0.
- Keine zentrale Reihenfolge und kein Server, der Inhalte speichert oder interpretiert.
- Kein Teilen zwischen Nutzern, keine Rollen und keine Schlüsselverzeichnisse.
- Keine Synchronisation mit ungepaarten Geräten.

## 2. Begriffe und Bezeichner

| Begriff | Bedeutung |
|---|---|
| `VaultId` | zufällige 128-Bit-ID des Vaults |
| `DeviceId` | 128-Bit-Hash der gebundenen Geräteschlüssel (siehe Crypto-Spec) |
| `ItemId` | zufällige 128-Bit-ID eines Items |
| `AttachmentId` | zufällige 128-Bit-ID eines Anhangs |
| `Dot` | `(DeviceId, counter)` – eindeutige Kennung einer Änderung |
| `CausalContext` | Version Vector: Abbildung `DeviceId → höchster gesehener Counter` |
| `Epoch` | Zähler der Vault-Schlüsselgeneration |
| `Record` | signierter, verschlüsselter Item-/Tombstone-/Metadaten-Record |

Counter sind monoton pro Gerät und werden bei jeder lokalen Änderung erhöht. Sie werden nicht wiederverwendet.

## 3. Merge-Modell

Safeky verwendet ein **staatbasiertes Multi-Value-Register-Modell** (CRDT-artig) auf Feldebene. Es gibt kein globales Operationslog: Jedes Gerät speichert den aktuellen Zustand eines Items samt kausaler Metadaten und tauscht bei Bedarf vollständige, verschlüsselte Records aus.

### 3.1 Item-Zustand

Ein Item besteht aus:

- `context`: `CausalContext` des Items,
- `lifecycle`: Multi-Value-Register mit Werten `active` oder `deleted`; jede Feldbearbeitung schreibt zusätzlich ein frisches `active`-Dot,
- `fields`: Map von Feldnamen auf Multi-Value-Register (z. B. `title`, `username`, `password`, `urls`, `totp`, `passkeys`, `notes`, `custom_fields`),
- `payload`: verschlüsselter Inhalt, der die Werte und Konfliktwerte enthält,
- `state_digest`: keyed Digest über den kanonischen Klartextzustand (siehe Crypto-Spec).

Die Referenzimplementierung dieser Regeln liegt in [`../crates/safeky-sync`](../crates/safeky-sync/src/lib.rs) und wird mit Unit- und Random-Property-Tests (Kommutativität, Idempotenz, Assoziativität, Konfliktauflösung) geprüft.

Ein Multi-Value-Register `R` ist eine Menge von Einträgen `(dot, value)` mit der Invariante, dass kein `dot` von einem anderen Eintrag desselben Registers kausal dominiert wird.

### 3.2 Lokale Änderung

Bei einer Änderung an Item `I` auf Gerät `D`:

1. `counter = context[D] + 1`; `dot = (D, counter)`.
2. `context[D] = counter`; alle anderen Einträge in `context` bleiben erhalten.
3. Das geänderte Feld-Register wird durch `{(dot, neuer_wert)}` ersetzt.
4. Andere Felder bleiben unverändert.
5. Zusätzlich wird ein frisches `Active`-Lebenszyklus-Dot geschrieben (eigenes Dot, das den Lifecycle ersetzt). Eine Bearbeitung ist damit auch die Aussage „das Item existiert“. Erst dadurch wird „Löschen auf A gegen Bearbeiten auf B“ zu einem sichtbaren Lifecycle-Konflikt statt zu einem stillen Sieg des Löschens.
6. Der Record wird neu verschlüsselt, signiert und lokal gespeichert.

Eine Nutzerauflösung eines Konflikts ist ebenfalls eine lokale Änderung und erzeugt ein neues Dot, das die Konfliktwerte dominiert. Zwei gleichzeitige Löschungen auf verschiedenen Geräten erzeugen zwei `Deleted`-Dots, gelten aber nicht als Konflikt: Das Item ist gelöscht, sobald alle aktiven Lifecycle-Werte `Deleted` sind. Ein Konflikt liegt nur vor, wenn gleichzeitig `Active` und `Deleted` vorhanden sind.

### 3.3 Merge zweier Zustände A und B

Ein Eintrag `(dot, value)` in einem Register ist nur dann aktiv, wenn er noch nicht durch eine spätere Änderung ersetzt wurde. `context` enthält **alle** jemals gesehenen Dots – auch die noch aktiven. Deshalb reicht „Dot ist in context enthalten“ nicht als Superseded-Kriterium.

1. `C = componentwise_max(A.context, B.context)`.
2. Für jedes Feld-Register `R`:
   - Bilde die Vereinigung der Einträge aus `A.register` und `B.register`.
   - Entferne einen Eintrag `(d, v)` aus `A.register`, wenn `d` in `B.context` enthalten **und nicht** in `B.register` enthalten ist. Das bedeutet: B hat `d` gesehen und inzwischen durch eine neuere Änderung ersetzt.
   - Entferne symmetrisch einen Eintrag `(d, v)` aus `B.register`, wenn `d` in `A.context` enthalten **und nicht** in `A.register` enthalten ist.
   - Entferne Duplikate mit identischem `dot` und identischem Wert.
   - Haben zwei Einträge dasselbe `dot`, aber unterschiedliche Werte, liegt eine Protokollverletzung oder Äquivokation vor: Record ablehnen und Sicherheitsereignis melden.
3. Enthält ein Register nach dem Merge keinen Eintrag, ist der Record ungültig und wird abgelehnt. Jeder aktive Dot muss im zugehörigen `context` enthalten sein; auch das wird validiert.
4. Die Konfliktwerte werden deterministisch sortiert (z. B. nach `DeviceId`, dann Counter), damit Digests und UI stabil sind.

> **Review-Hinweis (M0):** Eine frühere Fassung dieses Entwurfs strich Einträge allein anhand von `context`. Das hätte einen gemeinsamen, unveränderten Eintrag gelöscht, sobald beide Geräte denselben Dot in ihrem Kontext tragen. Die obige Regel prüft zusätzlich, ob der Dot im anderen Register noch vorhanden ist. Diese Logik muss in M1 mit Property-Tests (Konvergenz, Idempotenz, Assoziativität, Kommutativität) abgesichert werden.

### 3.4 Beispiele

**Gleichzeitige Passwortänderung.** Gerät A und B ändern offline dasselbe Passwort. `dot_A` ist nicht in `B.context`, `dot_B` nicht in `A.context`. Nach dem Merge enthält das Passwort-Register beide Werte. Die UI zeigt einen Konflikt; der Nutzer wählt einen Wert oder gibt einen neuen ein. Die Auflösung auf A erzeugt `dot_C`; sobald B diesen Zustand merged, sind `dot_A` und `dot_B` dominiert und der Konflikt ist aufgelöst.

**Sequentielle Änderung.** B hat A's Änderung bereits gesehen und ändert danach das Feld. `dot_A` ist in `B.context`; nach dem Merge bleibt nur B's neuerer Wert.

**Löschen vs. Ändern.** A löscht, B ändert offline. `lifecycle` enthält nach dem Merge `deleted` und `active`; das Item bleibt mit Konfliktmarkierung sichtbar. Der Nutzer entscheidet: wiederherstellen oder endgültig löschen. Löschen dominiert nur dann, wenn es die Änderung kausal gesehen hat.

**Löschen dominiert.** Wurde B's Änderung von A vor dem Löschen gesehen, ist `dot_B` in `A.context`; nach dem Merge bleibt nur `deleted`.

### 3.5 Tombstones und Aufbewahrung

- Ein gelöschtes Item bleibt als Tombstone-Record erhalten, bis **alle derzeit in der Geräteliste geführten Geräte** die Löschung kausal übernommen haben.
- Ein Gerät signalisiert den Übernahme stand über seinen `CausalContext` in der Sync-Zusammenfassung. Ein Tombstone wird lokal entfernt, wenn alle aktiven Geräte ihn dominieren.
- Geräte, die lange offline waren, erhalten Tombstones weiterhin, solange sie in der Geräteliste stehen. Wird ein Gerät widerrufen, entfällt es aus dieser Bedingung.
- Ein neues Gerät erhält einen verschlüsselten Snapshot ohne bereits bereinigte Tombstones; es startet keinen Wiederbelebungsversuch.
- Diese Regel kann dazu führen, dass Tombstones lange aufbewahrt werden. Das ist für einen persönlichen Vault akzeptabel; Speicheroptimierung ist nachrangig gegenüber Datenverlustfreiheit.

## 4. Zusammenfassungen und Delta-Erkennung

Zu Beginn einer Sync-Sitzung tauschen die Geräte **Zusammenfassungen** aus:

```text
VaultSummary {
  vault_id, epoch, protocol_version, device_id,
  device_list_digest,
  items: [ { item_id, record_type, state_digest } ],
  attachments: [ { attachment_id, size, digest? } ],
  causal_context: CausalContext   // für Tombstone-Aufräumen
}
```

- `state_digest` ist der keyed HMAC über den kanonischen Klartextzustand (siehe Crypto-Spec). Gleicher Digest bedeutet mit überwältigender Wahrscheinlichkeit gleicher Zustand; unterschiedliche Digests lösen eine Übertragung des Records aus.
- Der Digest verrät ohne VaultKey nichts über den Inhalt. Die Zusammenfassung wird ausschließlich über die authentifizierte Verbindung zwischen gepaarten Geräten übertragen.
- Große Vaults werden in Chunks übertragen; eine spätere Optimierung über Merkle-Bäume ist möglich, aber nicht für v1.0 erforderlich.
- Anhänge werden nicht in die Item-Zusammenfassung gepackt, sondern über `attachment_id` und Größe referenziert. Das empfangende Gerät fordert nur fehlende Blobs an.

## 5. Sync-Sitzung

### 5.1 Voraussetzungen

- Beide Geräte sind gepaart, entsperrt und kennen denselben Vault.
- Die Verbindung ist authentifiziert (Geräteschlüssel) und transportverschlüsselt (QUIC/TLS 1.3, hybrid PQ wo verfügbar).
- Die Geräteliste des Peers wird anhand der lokalen, signierten Liste geprüft.

### 5.2 Ablauf

```text
A                                   B
│──── Hello(vault, epoch, device) ──►│
│◄─── Hello(vault, epoch, device) ────│
│──── Summary (Chunks) ──────────────►│
│◄─── Summary (Chunks) ───────────────│
│◄─── Want(item_ids, attachment_ids) ─│
│──── Records (signiert, verschlüsselt, gebatcht) ──►│
│──── Blobs (verschlüsselt, gestreamt) ──────────────►│
│◄─── Applied(state_digests) ─────────│
│──── Applied(state_digests) ────────►│
│──── Done / nächste Runde ──────────►│
```

1. **Hello:** Protokollversion, Vault-ID, Epoche, Geräte-ID und Gerätelisten-Digest austauschen. Unbekannte Vaults oder nicht vertrauenswürdige Geräte werden sofort abgelehnt.
2. **Summary:** Beide Seiten senden ihre Zusammenfassung in Chunks. Aus den Differenzen ergeben sich die anzufordernden Records und fehlenden Anhänge.
3. **Want / Records:** Der Empfänger fordert die fehlenden IDs an. Der Sender sendet signierte Records in Batches. Der Empfänger prüft für jeden Record:
   - Signatur des sendenden Geräts gegen die Geräteliste,
   - Vault-ID und Epoche,
   - kanonische Kodierung und Größenlimits,
   - `state_digest` nach dem Merge (muss dem erwarteten Zustand entsprechen).
4. **Merge:** Der Record wird entschlüsselt und gemäß § 3 in den lokalen Zustand gemergt. Das Ergebnis wird in einer lokalen Transaktion gespeichert.
5. **Anhänge:** Fehlende Blobs werden in Chunks gestreamt, entschlüsselt geprüft und gespeichert. Abbruch mitten im Blob führt nicht zu einem sichtbaren Teil-Anhang.
6. **Applied / Done:** Empfangene Zustände werden bestätigt. Beide Seiten wiederholen den Abgleich, bis keine Differenzen mehr bestehen oder die maximale Rundenzahl erreicht ist.
7. **Lokale Änderungen während des Syncs:** Sie bleiben in der lokalen Outbox und werden in der nächsten Runde oder beim nächsten Sync berücksichtigt. Der lokale Zustand wird nie durch einen älteren Peer-Stand überschrieben – es wird immer gemergt.

### 5.3 Epochen-Konflikt

- Hat ein Peer eine niedrigere Epoche (z. B. weil ein Gerät widerrufen wurde), verweigert das Gerät mit der höheren Epoche das Mergen von Inhalten der alten Epoche.
- Ist der Peer noch in der aktuellen Geräteliste, erhält er den neuen RootKey (gewrappt an seinen hybriden KEM-Public-Key) und den aktuellen Snapshot. Voraussetzung: Der sendende Peer besitzt den neuen RootKey und die Signatur der Geräteliste.
- Ist der Peer nicht mehr in der Geräteliste, wird die Verbindung abgelehnt.
- Bei gleichzeitig entstandenen, unterschiedlichen Epochen mit derselben Nummer wird die höhere, gültig signierte Epoche bevorzugt; bleibt ein Widerspruch, muss der Nutzer entscheiden. Die genaue Konfliktregel ist in M3 als ADR festzuhalten.

### 5.4 Fehler, Wiederaufnahme und Grenzen

- Jede Nachricht ist idempotent behandelbar; Records werden anhand `(item_id, state_digest)` erkannt. Ein erneuter Merge desselben Zustands ändert nichts.
- Verbindungsabbrüche sind erlaubt; die Sitzung beginnt mit einem neuen Summary-Abgleich. Es gibt keinen fragilen Sitzungszustand, der einen Neustart verhindert.
- Limits (werden in M3 konkretisiert): maximale Record-Größe, maximale Batch-Größe, maximale Anzahl Items pro Summary-Chunk, maximale Anhangsgröße, Zeitlimits pro Schritt, maximale Rundenzahl.
- Unbekannte Protokollversionen, Suiten oder Record-Typen werden abgelehnt, nicht ignoriert.
- Fehlgeschlagene Signaturprüfung, nicht-kanonisches CBOR oder Äquivokation führen zum Abbruch der Sitzung und zu einem lokalen Sicherheitsereignis.

## 6. Gerätepaarung

### 6.1 Ausgangslage

Das neue Gerät besitzt noch keine Vault-Schlüssel. Es erzeugt zunächst seine hybriden Geräteschlüssel (Signatur und KEM). Das Bestandsgerät ist entsperrt und vertraut.

### 6.2 Ablauf mit QR-Code

1. **Einladung:** Das Bestandsgerät erzeugt eine kurzlebige Einladung mit Protokollversion, eigener `DeviceId`, öffentlichen Signatur-/KEM-Schlüsseln, Nonce, Ablaufzeit und optional Relay-/Adresshinweisen. Sie wird als QR-Code angezeigt und kann zusätzlich als Textdatei exportiert werden. Die Einladung ist vom Bestandsgerät signiert.
2. **Scannen:** Das neue Gerät scannt den QR-Code, erzeugt seine Schlüssel und eine eigene Nonce und nimmt Kontakt über den angegebenen Transportweg auf.
3. **Schlüsselaustausch:** Beide Seiten führen einen hybriden KEM-Austausch mit Commitment-Reveal durch. Der Einladungs-Hash und beide Nonces gehen in das Transkript ein.
4. **SAS:** Beide Geräte zeigen denselben Short Authentication String (z. B. 8 Ziffern oder eine gleichwertige Zeichenfolge). Der Nutzer bestätigt ihn auf **beiden** Geräten. Stimmt er nicht überein oder wird die Bestätigung abgelehnt, wird die Paarung abgebrochen.
5. **Schlüsseltransfer:** Das Bestandsgerät wrappt den RootKey mit hybridem KEM an den neuen Geräte-KEM-Schlüssel und signiert die Übertragung. Das neue Gerät entsperrt und wrappt den RootKey unter seiner eigenen lokalen KEK.
6. **Geräteliste:** Das Bestandsgerät trägt das neue Gerät in die signierte Geräteliste ein. Weitere Geräte übernehmen die Änderung nach Signaturprüfung.
7. **Erstsynchronisation:** Das neue Gerät erhält einen verschlüsselten Snapshot und die fehlenden Anhänge. Es startet keine eigenen Änderungen, bevor der Snapshot vollständig und verifiziert ist.

### 6.3 Paarung ohne Kamera

Für Desktop-zu-Desktop steht derselbe Einladungsinhalt als Zeichenkette oder Datei zur Verfügung. Der SAS muss über einen zweiten Kanal verglichen werden (z. B. Anzeige auf beiden Geräten). Die kryptografischen Schritte bleiben identisch.

### 6.4 Sicherheit der Paarung

- Die Einladung ist zeitlich begrenzt und nur einmal verwendbar.
- Das Bestandsgerät muss entsperrt sein; Paarung aus dem gesperrten Zustand ist nicht möglich.
- Der SAS wird erst nach Austausch bindender Commitments angezeigt, damit ein Man-in-the-Middle ihn nicht durch Grinding beeinflussen kann.
- Nach erfolgreicher Paarung werden alle Sitzungsschlüssel verworfen.
- Ein kompromittiertes Bestandsgerät kann weitere Geräte hinzufügen; das ist bei Einzelbenutzer-Vaults unvermeidbar und wird durch die sichtbare Geräteliste und Widerrufsmöglichkeit adressiert.

## 7. Geräteliste, Widerruf und Schlüsselrotation

### 7.1 Geräteliste

- Die Geräteliste enthält für jedes Gerät: `DeviceId`, öffentliche Signatur- und KEM-Schlüssel, Anzeigename, Aufnahmezeitpunkt, Status (`active`, `revoked`), Signatur der ausstellenden Geräte.
- Änderungen werden als signierte Vault-Metadaten-Records synchronisiert.
- Die Geräteliste ist für alle aktiven Geräte sichtbar. Unbekannte Geräte werden nie automatisch akzeptiert.

### 7.2 Widerruf

Ein Widerruf wird auf einem entsperrten, vertrauenswürdigen Gerät ausgelöst:

1. Zielgerät in der Geräteliste auf `revoked` setzen und signieren.
2. Neue zufällige Werte für RootKey, VaultKey (Epoche +1), alle ItemKeys und alle AttachmentKeys erzeugen.
3. Alle Items und Anhänge neu verschlüsseln; neue Wraps mit dem neuen VaultKey und RootKey erzeugen.
4. Den neuen RootKey für jede verbleibende aktive Geräte-ID per hybridem KEM wrappen und als „pending key transfer“ speichern, bis das jeweilige Gerät bestätigt hat.
5. Recovery-Code mit dem neuen RootKey neu wrappen (der alte Recovery-Wrap wird ungültig).
6. Geräteliste und neue Records signieren und an verbleibende Geräte synchronisieren.

Verbleibende Geräte, die beim Widerruf offline sind, erhalten den neuen RootKey und den neuen Snapshot beim nächsten Sync. Sie prüfen die Signatur der Geräteliste und die neue Epoche, bevor sie ihren Zustand ersetzen.

**Grenze:** Ein widerrufenes Gerät kann bereits heruntergeladene alte Daten und Schlüssel behalten. Es kann keine neuen Daten der aktuellen Epoche entschlüsseln. „Widerruf“ ist daher kein Löschen auf dem entfernten Gerät.

### 7.3 Verhalten bei verlorenem Gerät

- Sofort auf einem verbleibenden Gerät widerrufen, damit neue Änderungen nicht mehr mit dem alten Schlüssel geschützt sind.
- Master-Passphrase auf verbleibenden Geräten ändern, falls sie auf dem verlorenen Gerät bekannt war.
- Passkeys und Passwörter, die auf dem verlorenen Gerät exponiert waren, nach Möglichkeit beim jeweiligen Dienst rotieren.

## 8. Transport-Abstraktion

Der Sync-Core kennt nur eine `SyncTransport`-Schnittstelle:

```text
trait SyncTransport {
    discover_peers() -> Vec<PeerHint>;
    connect(device_id, hint) -> Session;
    send(session, bytes);
    recv(session) -> bytes;
}
```

- **Gewählt:** `iroh` 1.7 (ADR-0005) mit QUIC, NAT-Traversal und Relay-Fallback. `libp2p` wurde im M0-Spike als Alternative geprüft und verworfen.
- **Produktions-Preset:** kein `N0`-Preset; konfigurierte/selfhosted Relays, direkte Adressen und LAN-Discovery. Die Relay-URL wird in der Pairing-Einladung mitgegeben.
- Relays sind reine Paketweiterleiter; sie terminieren keine Vault-Verschlüsselung und speichern nichts.
- Discovery-Ergebnisse sind unverbindliche Hinweise; die Authentifizierung erfolgt immer über die gepaarten Geräteschlüssel.

## 9. Umsetzungsstand (M3) und Abweichungen vom ursprünglichen Entwurf

Der M3-Kern ist in [`../crates/safeky-p2p`](../crates/safeky-p2p/src/lib.rs) und [`../crates/safeky-p2p-iroh`](../crates/safeky-p2p-iroh/src/lib.rs) implementiert. Verbindliche Detailentscheidungen stehen in [ADR-0006](adr/0006-pairing-device-list-revocation.md) und [ADR-0007](adr/0007-relay-discovery-strategy.md). Die wichtigsten Konkretisierungen:

- **Pairing:** Signierte `PairingOffer`s mit Gerätename, Ablaufzeit und Relay-Hinweisen; Commitment-Reveal (beide Seiten tauschen zuerst `SHA-512("safeky/v1/pairing-offer-commitment" || len(offer) || offer)` aus und offenbaren ihre Angebote erst danach, bevor der 8-stellige SAS berechnet wird); der Joiner pinnt das Inviter-Angebot aus der signierten Einladung und prüft Reveal-Antwort und Pairing-Bundle dagegen. Hybrid verschlüsseltes und signiertes `PairingBundle` mit RootKey, VaultKey, Epoche und signierter Geräteliste (AAD bindet Transkript und Listen-Digest); Einladung als Text-/QR-fähiger Block `safeky-invite-v1`; Pairing über iroh ALPN `safeky-pair/1` mit Bestätigung auf beiden Geräten (UI verlangt Eingabe des SAS) und einmaliger Auslieferung. Ablaufzeiten werden auch in `SyncNode::accept_joiner`, `PairingBundle::create/open` und beim Bundle-Fetch geprüft.
- **Geräteliste:** Monotone, signierte Liste mit Revision als Trust Anchor (kein CRDT in v1.0); Widerruf ist monoton, Reaktivierung/Entfernung ausgeschlossen, gleiche Revision mit abweichendem Digest wird als Fork abgelehnt. Details siehe ADR-0006.
- **Widerruf:** Neue Epoche, Rotation von RootKey/VaultKey/ItemKeys im Vault (`UnlockedVault::rotate_keys`), Key-Transfer als signierter `EpochKeyGrant` (hybrides KEM, gebunden an Listen-Digest) plus Snapshot an verbleibende aktive Geräte. Stale aktive Geräte mergen keine alten Epochendaten; widerrufene Geräte werden abgelehnt. Gleichzeitige Epochenrotationen werden erkannt, aber nicht automatisch verhandelt. Fehlgeschlagene Epochen-Updates rollen Geräteliste, Schlüssel, Epoche, Items, Ordner, Anhänge und Peer-Kontexte vollständig zurück. Sync-Bundles tragen eine eigene Gerätesignatur über das Envelope; der Transport verifiziert Sender und Bundle-Signatur, bevor er Key-Grants/Snapshots sendet oder Peer-Adressen lernt.
- **Item-, Ordner- und Anhang-Modell:** `safeky-model::Item`-Felder und typspezifische Unterfelder werden als eigene Multi-Value-Register geführt; `updated_at` wird deterministisch als größter Zeitstempel gemergt, alle anderen Felder und der Lifecycle bleiben konfliktfähig. `Null` repräsentiert fehlende optionale Felder. Ungelöste Konflikte liefern `P2pError::Conflict` und werden über `resolve_field`, `restore_item`, `delete_item` aufgelöst. Ordner (`name`, `parent_id`, Lifecycle) laufen als eigene kausale Dokumente im selben Bundle und werden als Ordner-Liste in den Vault übernommen; Anhangs-Blobs werden als signierte, verschlüsselte Attachment-Records (max. 16 MiB pro Blob, max. 64 MiB gesamt pro Vault) übertragen und im Sync-Store persistiert. Bundle-Größe max. 80 MiB, Transport-Frame max. 96 MiB; Überschreitungen liefern einen klaren Fehler. (Konflikt-UI für Ordnerkonflikte ist noch nicht ausgebaut.)
- **Transport:** `iroh` 1.7 mit `presets::Minimal`, explizit konfigurierten Custom-Relays oder deaktiviertem Relay, mDNS-Lookup über `iroh-mdns-address-lookup` (Dienstname `safeky-sync`), kein `N0`-Preset. Sync über ALPN `safeky-sync/1` mit Gerätelisten-Update, Key-Grant/Snapshot bei Epochenunterschied und Fehlerrahmen. Relay-only-Betrieb wurde mit einem lokal gestarteten `iroh-relay` getestet; echte Cross-NAT-/CGNAT-Feldtests stehen aus.
- **Persistenz:** Verschlüsselter SQLite-Store (`save_sqlite`/`load_sqlite`, Format v3) mit Root-Key-Verifier, verschlüsselter Geräteidentität, Item-/Ordner-Dokumenten sowie verschlüsselten Anhangs-Blobs; die Geräteliste wird mit einem RootKey-Subkey und AAD `vault_id || epoch` versiegelt gespeichert, beim Laden entsiegelt und gegen die aktive lokale Geräte-ID geprüft (kein Klartext-Swap alter signierter Listen). RootKey/VaultKey werden nie in der Datenbank abgelegt. `peer_contexts` für Tombstone-Bereinigung werden im Speicher geführt und nach Neustart aus neuen Bundles wieder aufgebaut; die Bereinigung ist nicht automatisch aktiv und als Trust-Boundary-Annahme dokumentiert.
- **CLI-Referenzfluss (Entwurf):** `safeky sync-init`, `sync-invite`, `sync-join`, `sync-now`, `devices`, `revoke` verbinden Vault, SQLite-Store, Pairing und iroh-Transport.
- **Desktop-App & Tray (Alpha):** [`../apps/desktop`](../apps/desktop/README.md) – Tauri-2-GUI mit QR-/SAS-Pairing, Geräteliste/Widerruf, Peer-Verwaltung, Konfliktlöse-UI, manuellem/automatischem Hintergrund-Sync und Tray-Agent. Die App hält während der entsperrten Sitzung einen langlebigen iroh-Endpunkt mit stabilem Transport-Schlüssel; Sync-Anfragen und -Antworten tragen Adresshinweise, die als gelernte Peer-Hinweise gespeichert werden. Epochenwechsel werden lokal mit Passphrase und Recovery-Code nachgezogen (`complete_epoch_rotation`).

## 10. Offene Fragen (M0/M3; nicht Teil des eingefrorenen v1-Wire-Formats)

1. **State-Digest vs. kausale Zusammenfassung:** Aktuell werden vollständige Bundles ausgetauscht (kein Delta-Summary mit State-Digest). Delta-Erkennung, Chunking und Merkle-Bäume bleiben für große Vaults offen.
2. **Geräteliste als CRDT:** In v1.0 bewusst nicht umgesetzt; gleichzeitige Änderungen erzeugen einen Fork, der manuell aufgelöst werden muss (ADR-0006).
3. **Epochen-Kollision:** Wird erkannt, aber nicht automatisch verhandelt; manuelle Wiederherstellung nötig (ADR-0006).
4. **Pairing-Format:** Konkretisiert in ADR-0006/v0.3 inklusive Commitment-Reveal, Offer-Pinning im Joiner und Ablaufprüfung; die v1-Wire-Formate sind mit ADR-0008 intern eingefroren; offen sind lediglich formale QR-Darstellungsdetails und finale UI-Texte.
5. **Transport:** `iroh` 1.7 gewählt (ADR-0005); Verhalten hinter CGNAT, IPv6, restriktiven Firmennetzen und auf Android ist noch nicht real gemessen.
6. **Relay-Betrieb:** Kein Standard-Relay; Nutzer konfigurieren eigene Relays (ADR-0007). Selfhosting-Dokumentation, TLS/Zugriffskontrolle und Metadatenminimierung stehen aus.
7. **Große Vaults:** Vollständige Bundles pro Sync inklusive aller Anhangs-Blobs; Chunking, Merkle-Bäume und Delta-Übertragung für viele/large Anhänge sind offen. Gelöschte Anhangs-Blobs werden lokal entfernt, aber nicht per Tombstone im Bundle bereinigt.
8. **Gleichzeitige lokale Änderungen während des Syncs:** Sync arbeitet mit einem Snapshot des lokalen Zustands; Transaktions-/Outbox-Semantik für parallele lokale Edits während eines laufenden Syncs ist noch zu schärfen.
9. **Wiederherstellung:** Verhalten, wenn ein Gerät mit einer älteren, aber formal gültigen Geräteliste zurückkehrt: Stale Listen werden abgelehnt; ein Gerät mit älterer Epoche erhält Liste, Grant und Snapshot (ADR-0006). Backup-Restore-Ablauf bleibt M2/M7-Thema.
10. **Pairing-UI und Tray-Agent:** Für Windows steht die Desktop-Alpha mit QR-Anzeige, SAS-Bestätigung, Geräteliste, Konflikt-UI, „Jetzt synchronisieren“ und Tray-Hintergrund-Sync bereit; Android/Browser-Extensions und macOS/Linux-Builds folgen. Offen bleiben Live-Neubindung des Endpunkts bei Relay-Änderungen, Auto-Lock und Hintergrund-Benachrichtigungen.
