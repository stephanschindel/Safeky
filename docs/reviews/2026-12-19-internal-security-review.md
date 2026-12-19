<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Internes Sicherheits- und Protokollreview

- **Status:** Interner Review; **kein unabhängiges Audit** (externes Audit bewusst nicht beauftragt, Entscheidung vom 19. Dezember 2026); Findings F-01–F-16 behoben bzw. als Trust-Boundary-Präzisierung umgesetzt, F-17 als Info bewusst akzeptiert; vertiefte Folgeprüfung in [`2026-12-19-internal-deep-review.md`](2026-12-19-internal-deep-review.md)
- **Datum:** 19. Dezember 2026
- **Gegenstand:** Arbeitsstand auf Basis Commit `1619ca3` inklusive der uncommitteten M2-/M1-Arbeiten (Import, Vault-Attachments, Sync-Ordner/Anhänge, Golden Vectors, Backup-Drill)
- **Bezug:** [`crypto-spec.md`](../crypto-spec.md), [`sync-protocol.md`](../sync-protocol.md), [`vault-format.md`](../vault-format.md), [`threat-model.md`](../threat-model.md), [`ROADMAP.md`](../ROADMAP.md)

> **Einordnung:** Dieses Review ist eine interne, KI-gestützte Code- und Spezifikationsprüfung. Es ersetzt kein unabhängiges Krypto-/Protokoll-Audit und keine formale Verifikation, Side-Channel-Messungen oder eine Prüfung der enthaltenen Krypto-Bibliotheken (`ml-kem`, `ml-dsa`, `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `argon2`). Ein externes Audit wird bewusst nicht beauftragt; die verbleibenden Risiken werden akzeptiert und in der [Tiefenprüfung](2026-12-19-internal-deep-review.md) dokumentiert. Der Format-Freeze erfolgt auf Basis der internen Prüfung nach Behebung der High-/Medium-Findings.

## 1. Umfang und Methode

Geprüft wurden:

- `crates/safeky-crypto`: `aead.rs`, `kdf.rs`, `hybrid_kem.rs`, `hybrid_sig.rs`, `lib.rs`
- `crates/safeky-model`: `cbor.rs`, `model.rs`, Parser-Robustheitstests
- `crates/safeky-vault`: `vault.rs`, `recovery.rs`, Container-/Attachment-/AAD-Format
- `crates/safeky-p2p`: `lib.rs` (Pairing, DeviceList, EpochKeyGrant, SyncNode/Bundles), `device.rs`, `item.rs`, `store.rs`
- `crates/safeky-p2p-iroh`: `lib.rs` (Framing, Sync-/Pair-Handler, Invite, Joiner, gelernte Peers)
- `crates/safeky-import`: `lib.rs`, `bitwarden_crypto.rs`, `kdbx.rs`, `onepux.rs`
- `apps/desktop`: `backend.rs`, `main.rs`, Tauri-Konfiguration/Capabilities, `ui/app.js`, `ui/index.html`, `ui/style.css`
- Abgleich mit `crypto-spec.md`, `sync-protocol.md`, `vault-format.md`, `threat-model.md` und den ADRs 0001–0007

Methode: manuelles Threat-/Datenfluss-Review, Abgleich Spezifikation gegen Implementierung, Prüfung der Negativ-/Mutations-/Golden-Tests. Die Test-Suite (`cargo test --workspace`, Desktop `cargo test`, Clippy, Kontrast-/Accessibility-Checks) war grün; das wird hier als Regressionsbasis, nicht als Sicherheitsnachweis gewertet.

## 2. Gesamtergebnis

**Urteil: Zum Zeitpunkt dieses Reviews noch nicht bereit für Format-Freeze oder ein externes Audit als „sauber“.** Die Grundarchitektur ist konservativ (kanonisches CBOR, AEAD mit frischen Nonces, getrennte Zwecke, hybride Signaturen ohne Fallback, signierte monotone Geräteliste). Es wurden **2 High-, 8 Medium- und 6 Low-Findings** identifiziert, überwiegend im Pairing-/Sync-Protokoll und in Integritäts-/Ressourcengrenzen. Die Findings F-01–F-16 wurden behoben (siehe § 6); die vertiefte Folgeprüfung und die bewusste Entscheidung gegen ein externes Audit stehen in [`2026-12-19-internal-deep-review.md`](2026-12-19-internal-deep-review.md).

| ID | Schwere | Kurztitel |
|---|---|---|
| F-01 | High | Joiner bindet erhaltenes Inviter-Angebot/Bundle nicht an die signierte Einladung |
| F-02 | High | Kein Commitment-Reveal vor SAS-Anzeige (Grinding-Angriff) |
| F-03 | Medium | `apply_epoch_update` rollt Geräteliste bei Fehler nicht zurück |
| F-04 | Medium | Sync-Handler antwortet/markiert Peer vor Authentifizierung des Sender-Bundles |
| F-05 | Medium | Kein Rollback-Schutz für Geräteliste und Sync-Store |
| F-06 | Medium | Vault-Container ohne authentisierten Vollständigkeitsnachweis (Record-Löschung unentdeckt) |
| F-07 | Medium | Größenkonflikt: 64-MiB-Anhang vs. 64-MiB-Sync-Nachricht, alle Blobs in einem Bundle |
| F-08 | Medium | Ressourcen-Exhaustion bei KDF-Parametern und Importdateien |
| F-09 | Medium | `atomic_write`: Temp-Dateirechte zu weit, auf Windows nicht atomar, kein `fsync` |
| F-10 | Medium | Lücken bei Zeroize/Geheimnis-Hygiene im Speicher |
| F-11 | Low | Ablaufzeit von Pairing-Angeboten wird in Kern-API/Bundle nicht erzwungen |
| F-12 | Low | Parser-Vorallokation/Größenlimits (Frames, Pairing-Invite) |
| F-13 | Low | Mindest-Passphrasenlänge im Kern und Argon2-Kalibrierung/Re-Wrap fehlen |
| F-14 | Low | Spezifikationsdrift zwischen `crypto-spec.md` und Implementierung |
| F-15 | Low | SAS-Bestätigung in der UI ist ein einzelner Klick ohne erneute Eingabe |
| F-16 | Low | Tombstone-Bereinigung vertraut gemeldeten Peer-Kontexten |
| F-17 | Info | Transport-Schlüssel in `settings.json` im Klartext (dokumentiert) |

## 3. Findings im Detail

### F-01 [High] Joiner bindet erhaltenes Inviter-Angebot/Bundle nicht an die signierte Einladung

**Orte:** `crates/safeky-p2p-iroh/src/lib.rs`: `PairingInvite::decode`, `PendingJoiner::start_internal`, `PendingJoiner::adopt_bundle`; `crates/safeky-p2p/src/lib.rs`: `PairingBundle::open/from_bytes`.

**Beschreibung:** Die Einladung enthält ein signiertes `PairingOffer` des Bestandsgeräts, aber `endpoint:`/`addr:`-Zeilen sind nicht Teil der Signatur. Beim Start sendet der Joiner sein Angebot an die Adresse aus der Einladung und akzeptiert das zurückgelieferte `inviter_offer` nur nach Selbstsignatur (`PairingOffer::from_bytes`), **ohne** zu prüfen, dass es dem in der Einladung signierten Angebot entspricht (`identity`, `nonce`, Bytes). Ebenso prüft `adopt_bundle`/`PairingBundle::open` nicht, dass `bundle.inviter_offer` und `bundle.joiner_offer` den lokal erwarteten Angeboten entsprechen.

**Auswirkung:** Wird die Einladung (Text/QR) beim Transport manipuliert und nur die Endpoint-Adresse ausgetauscht, kann ein Angreifer dem Joiner ein eigenes, gültig signiertes Angebot präsentieren und später ein eigenes Pairing-Bundle liefern. Der Joiner übernimmt dann RootKey/VaultKey eines Angreifer-Vaults (bzw. wird in eine falsche Pairing-Sitzung gelotst). Der Angreifer erhält zwar nicht ohne Weiteres den echten RootKey, kann aber den neuen Vault kontrollieren und künftige Eingaben entschlüsseln. Zusammen mit fehlendem Commitment-Reveal (F-02) ist die SAS-Bindung nicht robust.

**Empfehlung:** Im `PendingJoiner` das erwartete Inviter-Angebot (Bytes/Digest plus Identität) pinnen und bei der Antwort sowie beim Bundle bytegenau vergleichen; `bundle.inviter_offer`/`bundle.joiner_offer` gegen die erwarteten Angebote prüfen. Endpoint-ID/Adressen in ein signiertes Einladungsformat aufnehmen oder über das Geräteschlüssel-/Transport-Binding absichern. Negativtests für substituierte Offers/Endpoints ergänzen.

### F-02 [High] Kein Commitment-Reveal vor SAS-Anzeige (SAS-Grinding)

**Orte:** `crates/safeky-p2p/src/lib.rs`: `PairingOffer`, `PairingBundle`; `crates/safeky-p2p-iroh/src/lib.rs`: `handle_pair_frame` (kind 0), `PendingJoiner::start_internal`, `confirm_pairing`; dokumentiert als offener Punkt in `sync-protocol.md` §6.4/§10.

**Beschreibung:** Beide Angebote werden im Klartext ausgetauscht; der SAS ist eine 8-stellige Dezimalzahl aus dem Hash beider Angebote. Der Joiner wählt sein Angebot (Nonce/Geräteschlüssel), nachdem er das Inviter-Angebot gesehen hat. Ein Man-in-the-Middle kann zwei parallele Sitzungen führen und eine der beiden Nonces durchprobieren, bis beide Geräte denselben SAS anzeigen (ca. 10^8 Hashes, offline auf GPU wirtschaftlich). Der SAS schützt dann nicht mehr gegen Schlüsselaustausch-Manipulation.

**Auswirkung:** Bei erfolgreichem Grinding kann ein MITM ein eigenes Gerät in die Geräteliste einschleusen bzw. die SAS-Bestätigung trotz Nutzervergleich täuschen. Der Angriff ist im Threat Model als „Man-in-the-Middle bei der Paarung“ relevant.

**Empfehlung:** Commitment-Reveal implementieren: Jede Seite sendet zuerst `commit = Hash(domain || offer_bytes || nonce)` und erst nach Erhalt des Gegen-Commitments das vollständige Angebot; SAS erst ableiten, nachdem beide Offenlegungen das Commitment verifizieren. Bundles/Proto-Version versionieren; Tests für abweichende Commitments und zu früh gesendete Reveals.

### F-03 [Medium] `apply_epoch_update` rollt die Geräteliste bei Fehler nicht zurück

**Ort:** `crates/safeky-p2p/src/lib.rs`: `SyncNode::apply_epoch_update`.

**Beschreibung:** Bei höherer Revision wird zuerst `self.apply_device_list(device_list)?` ausgeführt und `self.device_list` ersetzt. Schlägt danach `grant.open`, Digest-Bindung, Snapshot-Validierung oder `import_bundle` fehl, werden RootKey/VaultKey/Epoche/Items/Folders/Attachments/peer_contexts wiederhergestellt — **nicht** aber `device_list`.

**Auswirkung:** Ein abgelehnter Epochen-Update-Aufruf hinterlässt eine veränderte Trust-Liste (z. B. neu aufgenommenes/entferntes Gerät), obwohl die Operation gemäß Doku vollständig zurückrollen soll. Das kann Folgezustände inkonsistent machen und erschwert Fehleranalyse/Sicherheitsbewertung.

**Empfehlung:** Alte Geräteliste vor der Mutation sichern und im Fehlerpfad ebenfalls wiederherstellen; zusätzlich Negativtest ergänzen, der `device_list`-Identität nach fehlgeschlagenem Epoch-Update prüft.

### F-04 [Medium] Sync-Handler antwortet/markiert Peer vor Authentifizierung des Sender-Bundles

**Ort:** `crates/safeky-p2p-iroh/src/lib.rs`: `handle_sync_frame` (Kind 0, Zweig `header.epoch < node.epoch`), `inspect_bundle`.

**Beschreibung:** `inspect_bundle` liest nur die unauthentifizierte Kopfzeile (`vault_id`, `epoch`, `sender`). Im Zweig `header.epoch < node.epoch` wird geprüft, ob `header.sender` in der lokalen Geräteliste aktiv ist, und anschließend `key_update_response(node, header.sender)` erzeugt und `learned_peers` mit `endpoint_id = remote` und den vom Client gelieferten Hints aktualisiert — **ohne dass Signatur oder Inhalt des gesendeten Bundles verifiziert wurden**. Ebenso wird der Peer gelernt, bevor eine Signatur des Senders geprüft ist.

**Auswirkung:** Ein beliebiger Netzwerkangreifer mit Kenntnis einer aktiven Device-ID (oder durch Ausprobieren/Beobachten) kann Antworten mit Grant + verschlüsseltem Snapshot anstoßen (Bandbreiten-Amplifikation/Doppel-DoS) und die gelernten Peer-Adresshinweise für dieses Gerät auf eine Angreifer-Adresse umschreiben. Die Desktop-App übernimmt gelernte Adressen in `settings.peers`; nachfolgende Sync-Versuche gehen dann an den Angreifer (Payload bleibt durch Signaturen geschützt, aber Metadaten/Verfügbarkeit leiden). Der Angreifer kann Grant/Snapshot ohne Geräteschlüssel nicht entschlüsseln.

**Empfehlung:** Vor jeder Antwort und jedem Lernen von Peer-Hinweisen die Authentizität des Sender-Bundles prüfen (z. B. Signatur über einen authentifizierten Request, der Sender-ID + Bundle-Hash bindet; mindestens `import_bundle_from_peer` bzw. Signaturprüfung eines Records vor Antwort). Gelernte Adressen nur aus authentifizierten, signierten Sitzungen übernehmen und nicht durch unauthentisierte Hints überschreiben.

### F-05 [Medium] Kein Rollback-Schutz für Geräteliste und Sync-Store

**Orte:** `crates/safeky-p2p/src/store.rs`: `SyncNode::load_sqlite`, `save_sqlite`; `device_list` wird nur signiert, nicht mit dem RootKey/VaultKey authentifiziert gespeichert.

**Beschreibung:** `sync.db` enthält die Geräteliste öffentlich und signiert. `load_sqlite` prüft nur Signatur/Standalone/Gültigkeit und `vault_id`, aber keine Monotonie gegenüber einem früheren Stand und nicht, dass das lokale Gerät in der Liste aktiv ist. Ein lokaler Angreifer mit Schreibzugriff auf das gesperrte Gerät kann eine ältere, gültig signierte Geräteliste (z. B. aus der Zeit vor einem Widerruf) einsetzen; die verschlüsselten Blobs/Root-Key-Prüfer können dabei unverändert bleiben. Auch ältere gültige Item-/Ordner-/Attachment-Blobs derselben Epoche werden akzeptiert.

**Auswirkung:** Rollback der Trust-Liste kann einen widerrufenen Geräte-Eintrag wieder aktiv erscheinen lassen; beim nächsten Sync kann der Knoten diesem Gerät einen neuen `EpochKeyGrant` und Snapshot ausliefern (bei passender Konstellation) bzw. lokale Daten auf einen älteren Stand zurücksetzen. Das widerspricht der Widerrufs-/Integritätszusage bei lokalem Dateizugriff (Threat Model: Dieb eines gesperrten Geräts).

**Empfehlung:** Rollback-geschützte Persistenz einführen (z. B. Geräteliste/Revision/Epoch im verschlüsselten Vault- oder RootKey-authentifizierten Zustand verankern, Revisionszähler mit RootKey-MAC schützen, monotone Revision beim Laden gegen gespeicherten Floor prüfen); `load_sqlite` muss prüfen, dass die lokale Device-ID aktiv in der Liste steht. Rollback von Items/Anhängen als Restrisiko dokumentieren oder über authentisierte Metadaten begrenzen.

### F-06 [Medium] Vault-Container ohne authentisierten Vollständigkeitsnachweis

**Orte:** `crates/safeky-vault/src/vault.rs`: `VaultFile::to_bytes/from_bytes/unlock_with_root`.

**Beschreibung:** Jeder Item-/Attachment-Record und die Metadaten sind per AEAD geschützt, aber die **Menge** der Records und optionalen Top-Level-Felder ist nicht authentifiziert. `attachments` wird beim Parsen optional behandelt (`None` ⇒ leere Liste) und Record-Reihenfolge/-Anzahl ist nicht in einem MAC/Signatur-Manifest gebunden. Ein Angreifer mit Schreibzugriff auf ein Backup kann einzelne Record-Bytes entfernen (Item/Anhang verschwindet) oder das `attachments`-Feld weglassen, ohne dass die Entschlüsselung fehlschlägt; nur das betroffene Item-Payload bleibt evtl. mit hängender Referenz zurück.

**Auswirkung:** Heimliche Datenlöschung/Integritätsverlust in Backups bzw. lokalen Containern; die in der Roadmap geforderte „Integritätsprüfung“ ist nur auf Record-, nicht auf Container-Ebene erfüllt. Vertraulichkeit bleibt intakt.

**Empfehlung:** Authentisierten Container-Header/Manifest einführen (z. B. mit VaultKey gewrappter MAC über Suite, KDF-Parameter, Vault-ID, Epoche, sortierte Record-IDs/Digests, Anzahl sowie Formatversion; optional Signatur). Fehlende `attachments` nur in explizit alter Version tolerieren; Golden Vectors/Formatversion aktualisieren.

### F-07 [Medium] Größenkonflikt zwischen Anhängen und Sync-Nachrichten

**Orte:** `apps/desktop/src-tauri/src/backend.rs`: `add_attachment` (max. 64 MiB); `crates/safeky-p2p/src/lib.rs`: `MAX_SYNC_ATTACHMENT_BYTES = 64 MiB`, `export_bundle` (alle Anhänge im Bundle); `crates/safeky-p2p-iroh/src/lib.rs`: `MAX_MESSAGE_BYTES = 64 MiB`, `read_to_end`.

**Beschreibung:** Ein Anhang darf exakt 64 MiB groß sein; durch Record-/Frame-/AEAD-Overhead und die weiteren Teile des Bundles überschreitet jede Sync-Nachricht mit einem solchen Anhang das 64-MiB-Limit von `read_to_end`. Mehrere kleinere Anhänge werden ebenfalls gemeinsam in ein Bundle gepackt und können das Limit überschreiten. KDBX-Importe begrenzen Anhangsgrößen nicht auf 64 MiB.

**Auswirkung:** Legitime Vaults mit großen oder vielen Anhängen können nicht synchronisieren; ein Nutzer kann durch erlaubte Eingaben den Sync dauerhaft brechen (Verfügbarkeits-/Funktionsfehler). Zudem unnötige Speicherlast, da alle Blobs vollständig materialisiert werden.

**Empfehlung:** Blob-Streaming/Chunking mit separaten Nachrichten pro Anhang umsetzen oder Limits konsistent deutlich unter dem Nachrichtenlimit setzen und Gesamt-Bundle-Limits definieren; KDBX-/1PUX-Importgrößen an dasselbe Limit koppeln; Fehler mit klarer Meldung statt stiller Sync-Blockade.

### F-08 [Medium] Ressourcen-Exhaustion bei KDF-Parametern und Importdateien

**Orte:** `crates/safeky-import/src/bitwarden_crypto.rs`: `MAX_ARGON2_MEMORY_MIB = 1024`, `MAX_ARGON2_ITERATIONS = 100`, `MAX_ARGON2_PARALLELISM = 16`, `MAX_PBKDF2_ITERATIONS = 10_000_000`; `crates/safeky-vault/src/vault.rs`: KDF-Obergrenzen (`m_cost_kib` ≤ 1 GiB, `t_cost` ≤ 32, `p_cost` ≤ 16); Import-/Desktop-Pfade lesen Dateien vollständig in den Speicher.

**Beschreibung:** Die „begrenzten“ KDF-Parameter erlauben einem bösartigen verschlüsselten Bitwarden-Export oder Vault-Header extreme CPU-/Speicherlast (bis zu 1 GiB Argon2-Speicher × 100 Iterationen bzw. 1 GiB × 32; PBKDF2 bis 10 Mio.). Importdateien (JSON/KDBX/1PUX) haben außerhalb des ZIP-Decompressionslimits keine einheitliche Eingabegrößengrenze; KDBX-Anhänge können bis zur Dateigröße groß sein. Das Threat Model nennt „Speicher-Exhaustion“ durch bösartige Importdateien explizit.

**Auswirkung:** Ein präparierter Import oder Backup-Container kann den Desktop-Prozess oder das Gerät durch CPU-/RAM-Last blockieren oder abstürzen lassen (DoS). Kein Vertraulichkeitsverlust, aber Verfügbarkeit/Bedienbarkeit.

**Empfehlung:** Gesamtarbeitsgrenze definieren (z. B. `memory * iterations <= Budget` und realistische Bitwarden-Oberen wie 1 GiB, aber t/m begrenzt; PBKDF2 niedriger), Dateigrößenlimits vor dem Einlesen prüfen/streamen, KDBX-Anhänge pro Blob und gesamt begrenzen. Tests mit absichtlich übergroßen Parametern/Dateien.

### F-09 [Medium] `atomic_write`: Temp-Dateirechte, Windows-Atomizität und fehlendes `fsync`

**Ort:** `apps/desktop/src-tauri/src/backend.rs`: `atomic_write`, `restrict_file_permissions`.

**Beschreibung:**
1. Unix: `fs::write(&tmp, bytes)` legt die `.tmp`-Datei mit umgebasierenden Standardrechten an (typisch `0644`); `0600` wird erst nach `rename` auf den finalen Pfad gesetzt. In `settings.json.tmp` steht der Transport-Schlüssel im Klartext; bei Absturz/Stromausfall kann die Temp-Datei mit weiten Rechten liegen bleiben.
2. Windows: `if path.exists() { remove_file(path) }` gefolgt von `rename(tmp, path)` ist nicht atomar; ein Absturz zwischen Löschen und Umbenennen hinterlässt keine Vault-/Settings-/DB-Datei.
3. Es gibt kein `fsync` für Datei/Verzeichnis; ein Stromausfall kann eine scheinbar erfolgreiche Speicherung verlieren.

**Auswirkung:** Loker rechtliche Offenlegung des Transport-Schlüssels für andere lokale Benutzer auf Unix sowie Datenverlust/Verfügbarkeit bei Absturz/Stromausfall; verletzt die Anforderung „atomares Schreiben über temporäre Datei und Umbenennen“ und die „0600“-Zusage.

**Empfehlung:** Temporäre Datei mit `OpenOptions` (O_EXCL, `mode(0o600)`) und ohne folgende Rechteänderung anlegen; vor dem Rename `sync_all`; auf Windows atomare Replacement-API (`ReplaceFileW`/`MoveFileEx(MOVEFILE_REPLACE_EXISTING)`) bzw. Rust-`persist` mit `persist_noclobber`/tempfile-Strategie nutzen; Verzeichnis-`fsync` auf Unix. Temp-Reste sicher bereinigen.

### F-10 [Medium] Lücken bei Zeroize/Geheimnis-Hygiene im Speicher

**Orte:** `crates/safeky-model/src/model.rs` (Item-/Login-/Passkey-/Attachment-Strukturen), `crates/safeky-vault/src/vault.rs` (`UnlockedVault.attachments: BTreeMap<AttachmentId, Vec<u8>>`, `Item`-Strings), `crates/safeky-vault/src/recovery.rs` (`RecoveryCode::parse/encode` temporäre Vec/String), `apps/desktop/src-tauri/src/main.rs` (Tauri-Command-Argumente `String` für Passphrase/Passwort), `apps/desktop/src-tauri/src/backend.rs`.

**Beschreibung:** Schlüssel und AEAD-Puffer sind weitgehend `Zeroizing`/`zeroize`-geschützt, aber entschlüsselte Item-Felder, Passwörter, TOTP-Secrets, Passkey-Private-Keys und Anhangs-Blobs werden in `Item`/`Vec<u8>`/`String` gehalten und beim Sperren/Beenden nicht genullt. Tauri-Command-Parameter (`passphrase: String`, `password: String`) sind keine `Zeroizing`-Typen; `RecoveryCode::encode/parse` nutzen nicht-genullte Zwischenpuffer (`bytes`, `hex`, `normalized`).

**Auswirkung:** Klartext kann nach dem Sperren in freigegebenem Prozessspeicher, Swap oder Crash-Dumps verbleiben; das widerspricht der Speicher-Hygiene-Anforderung („Zeroize für Schlüssel und Klartext“, „keine Secrets in Crash-Reports“), auch wenn ein vollständig kompromittierter Prozess ohnehin außerhalb des Schutzumfangs liegt.

**Empfehlung:** Geheimnis tragende Modell-/Session-Typen mit `Zeroize`/`ZeroizeOnDrop` oder `secrecy`-Wrappern versehen; Anhangs-Blobs in `Zeroizing<Vec<u8>>` halten; Tauri-Commands auf `Zeroizing<String>`/`SecretString` umstellen und früh kopieren; Recovery-Temporäre zeroizen. Tests/Debug-Redaction beibehalten.

### F-11 [Low] Ablaufzeit von Pairing-Angeboten wird in Kern-API/Bundle nicht erzwungen

**Orte:** `crates/safeky-p2p/src/lib.rs`: `SyncNode::accept_joiner`, `PairingBundle::create/open/from_bytes`; `crates/safeky-p2p-iroh/src/lib.rs`: `confirm_pairing`, `fetch_bundle_once`.

**Beschreibung:** Die Ablaufprüfung erfolgt nur beim ersten Angebotsaustausch im Iroh-Handler (`handle_pair_frame` kind 0). `accept_joiner`, `PairingBundle::create` und `from_bytes/open` prüfen `is_expired` nicht; `confirm_pairing`/Bundle-Fetch prüfen nicht erneut. Direkte Core-Nutzer oder ein verzögertes Confirm/Fetch können abgelaufene Angebote verwenden.

**Auswirkung:** Schwächere Zeitbindung der Einmal-Paarung; in Kombination mit UI-Verzögerungen kann eine abgelaufene Einladung noch abgeschlossen werden. Kein direkter Schlüsselverlust ohne weitere Voraussetzungen.

**Empfehlung:** Ablaufzeit im Kern mit übergebenem `now` prüfen (nicht nur implizit Systemzeit) und bei Confirm/Fetch erneut prüfen; Tests für abgelaufene Angebote auf allen Ebenen.

### F-12 [Low] Parser-Vorallokation und fehlende Eingabegrenzen

**Orte:** `crates/safeky-p2p-iroh/src/lib.rs`: `parse_frame`, `PairingInvite::decode`; `crates/safeky-p2p/src/lib.rs`: CBOR-Decode-Limits; Importpfade.

**Beschreibung:** `parse_frame` alloziert für jedes 4-Byte-Feld einen Slice-Eintrag, bevor die erwartete Feldanzahl geprüft wird; 64 MiB aus Null-Längenfeldern erzeugen Millionen Vec-Einträge (~256 MB Speicherlast). `PairingInvite::decode` hat keine Längen- oder Zeilenbegrenzung; Importdateien werden vollständig gelesen. Die bestehenden CBOR-Limits (Tiefe 32, 100k Items) sind positiv, begrenzen aber Frame-Ebene nicht.

**Auswirkung:** Speicher-/CPU-DoS durch präparierte Frames/Einladungen, bevor fachliche Validierung greift.

**Empfehlung:** Maximale Feldanzahl pro Frame (z. B. 8) und maximale Invite-Länge früh prüfen; Slice-Vec mit fester Kapazität oder streamingfähigem Parser; Importdateigrößen vor dem Einlesen begrenzen.

### F-13 [Low] Mindest-Passphrasenlänge im Kern und Argon2-Kalibrierung/Re-Wrap fehlen

**Orte:** `crates/safeky-vault/src/vault.rs`: `VaultFile::create/from_paired/change_passphrase` (nur leer verboten); `apps/desktop/src-tauri/src/backend.rs`: `validate_passphrase` (min. 8 Zeichen); `docs/crypto-spec.md` §2 (Kalibrierung, Untergrenze, transparentes Re-Wrap).

**Beschreibung:** Der Core akzeptiert beliebige nicht-leere Passphrasen; die Desktop-Grenze von 8 Zeichen liegt unter der im Spec genannten starken Passphrase-/Kalibrierungsstrategie. Die spezifizierte Argon2id-Kalibrierung (0,5–1,5 s) und das transparente Re-Wrap schwächerer Parameter sind nicht implementiert; es gilt fest `Argon2Params::default()` (64 MiB, t=3, p=1).

**Auswirkung:** Schwache Nutzerpassphrasen bleiben offline leichter angreifbar; auf sehr langsamen Geräten kann der feste Default zu langsam sein, auf schnellen Geräten unnötig schwach gegenüber Kalibrierung. Kein akutes Implementierungsleck, aber Abweichung von der Sicherheitsvorgabe.

**Empfehlung:** Mindestlänge/Passphrasenprüfung zentral im Core oder in einer gemeinsamen Policy definieren; Kalibrierungsroutine mit sicherer Untergrenze und optionales Re-Wrap implementieren; Entscheidung in der Spec dokumentieren, falls die Alpha bewusst beim festen Default bleibt.

### F-14 [Low] Spezifikationsdrift zwischen `crypto-spec.md` und Implementierung

**Orte:** `docs/crypto-spec.md` §§4.1, 5, 7, 8, 9.5 vs. `vault.rs`, `safeky-p2p`, `safeky-p2p-iroh`.

**Beschreibung:** Mehrere Stellen sind nicht mehr deckungsgleich:
- §4.1 beschreibt AAD-Felder (`suite`, `record_type`, `record_id`, `recipient`) generisch, während `vault-format.md`/Code feste Maps je Zweck (`format`, `purpose`, `vault_id`, `epoch`, `item_id`/`attachment_id`) verwenden.
- §5 verlangt bei ML-KEM-Decapsulation `ok = false` → Ablehnung; der Code nutzt die implizite Rejection-Eigenschaft von `ml-kem` (kein `ok`-Rückgabewert) und verlässt sich auf nachfolgende AEAD-Authentifizierung.
- §7/§9.3 beschreiben RootKey-Transfer im Pairing und VaultKey per anschließendem Sync; das Bundle überträgt RootKey **und** VaultKey.
- §8 (State-Digest/Summary/Delta) ist noch nicht implementiert (vollständige Bundles); §9.5 (Backup-Passphrase getrennt) ist im Single-File-Container nicht als separater Backup-Wrap umgesetzt.
- KDF-Kalibrierung/Re-Wrap (§2) fehlt (siehe F-13).

**Auswirkung:** Review- und Implementierungsgrundlage driftet auseinander; externe Auditoren bewerten sonst eine andere Spezifikation als den Code. Kein direkter Exploit, aber Prozess-/Zertifizierungsrisiko.

**Empfehlung:** Vor Format-Freeze die Specs auf den tatsächlichen Wire-Formaten/Golden-Vektoren synchronisieren oder Implementierung nachziehen; Abweichungen explizit als „bewusste Alpha-Abweichung“ markieren.

### F-15 [Low] SAS-Bestätigung in der UI ist ein einzelner Klick

**Ort:** `apps/desktop/ui/app.js`: `renderJoinSas`, `buildInvitePanel`/`confirm_invite`-Flows; `apps/desktop/src-tauri/src/backend.rs`: `join_confirm` (kein SAS-Parameter), `confirm_invite(sas)`.

**Beschreibung:** Die Joiner-UI zeigt den SAS und einen Button „SAS stimmt – Paarung abschließen“; es gibt keine Eingabe des SAS oder erzwungene Bestätigung mit Abgleich. `join_confirm` akzeptiert keinen SAS; die Sicherheit hängt daran, dass der Nutzer den angezeigten Code tatsächlich mit dem anderen Gerät vergleicht. Der Inviter prüft den eingegebenen/erwarteten SAS gegen den Sitzungswert, die UI kann aber dieselbe Anzeige einfach bestätigen.

**Auswirkung:** Erhöhtes Risiko, dass Nutzer die SAS-Prüfung überspringen/versehentlich bestätigen (Social Engineering, Gewohnheit). Kein kryptografischer Fehler, aber relevant für F-02.

**Empfehlung:** Bestätigung durch Abtippen/erneutes Eingeben der 8 Ziffern oder zumindest deutliche Verzögerung/Checkbox mit Abgleichshinweis; im Joiner-Flow den SAS-Wert serverseitig an die Bestätigung binden.

### F-16 [Low] Tombstone-Bereinigung vertraut gemeldeten Peer-Kontexten

**Orte:** `crates/safeky-p2p/src/lib.rs`: `import_bundle` (peer_contexts), `prune_tombstones`; `crates/safeky-p2p/src/item.rs`.

**Beschreibung:** `peer_contexts` wird aus den `CausalContext`-Feldern importierter Dokumente des jeweiligen Peers aktualisiert. Ein bösartiger oder fehlerhafter aktiver Peer kann in seinem Dokument Kontext-Einträge für andere Geräte behaupten, die er tatsächlich nie gesehen hat. `prune_tombstones` entfernt einen Tombstone, sobald alle aktiven Peers den Kontext des Tombstones zu „kennen“ scheinen. Ein später wieder auftauchender ehrlicher Peer kann dann einen alten aktiven Dotted-Wert einbringen und das Item wiederbeleben.

**Auswirkung:** Datenwiederbelebung/Konsistenzstörung durch kompromittiertes/fehlerhaftes Paar-Gerät; das Threat Model behandelt gepaarte Geräte als vertrauenswürdig, aber ein widerrufenes/kompromittiertes Gerät kann vor Widerruf solche Kontexte einbringen. Kein Vertraulichkeitsverlust.

**Empfehlung:** Tombstone-Aufbewahrung konservativer machen (z. B. zusätzliche lokale Sicherheitsfrist oder nur direkt von jedem Peer signierte „applied“-Bestätigungen statt transitiver Kontextfelder); Verhalten im Threat Model präzisieren.

### F-17 [Info] Transport-Schlüssel in `settings.json` im Klartext

**Ort:** `apps/desktop/src-tauri/src/backend.rs`: `Settings.transport_key`, `load_settings`/`save_settings`; Dokumentation in `apps/desktop/README.md`.

**Beschreibung:** Der 32-Byte-Transport-Schlüssel (iroh-Endpoint-Identität) liegt im Klartext in `settings.json`. Er schützt keine Vault-Daten; er ist nur für die Endpoint-ID/Transportidentität relevant. Ein lokaler Leser kann den Endpoint ID-technisch impersonieren und Verbindungsmetadaten/DoS beeinflussen; Vault-Payloads bleiben durch Gerätesignaturen/Ende-zu-Ende-Verschlüsselung geschützt.

**Empfehlung:** Als bewusstes, dokumentiertes Restrisiko beibehalten oder perspektivisch im OS-Keystore/verschlüsselt ablegen; in der Doku klar von Vault-Schlüsseln abgrenzen (bereits teilweise erfolgt).

## 4. Bestätigte positive Schutzmaßnahmen

- **Kanonisches CBOR:** strikte Ablehnung nicht-kanonischer Integer/Längen, Duplikate, unbekannter Felder, Tiefe/Item-Limits; Golden Vectors und deterministische Mutations-/Truncation-Tests vorhanden.
- **AEAD/Wrapping:** XChaCha20-Poly1305 mit zufälliger 192-Bit-Nonce je Verschlüsselung; getrennte Zwecke/Typen; Item-/Attachment-Keys pro Record; AAD bindet Format, Zweck, Vault-ID, Epoche und Record-ID; Golden Vectors für AADs.
- **KDF/Recovery:** Argon2id mit größenbegrenzten Header-Parametern; Recovery-Code mit Checksumme und separatem Argon2id-Wrap; Recovery-Debug redigiert.
- **Hybrid-KEM/Signatur:** beide Komponenten müssen erfolgreich sein, kein Fallback; Transkript bindet öffentliche Schlüssel, Ephemeralkey, Ciphertext und Kontext; Signatur bindet Kontext und Nachricht längenpräfigiert; Debug-/Key-Dumps redigiert; Zeroize für Schlüsselmaterial weitgehend vorhanden.
- **Geräteliste:** signierte monotone Revision; Widerruf monoton, Reaktivierung/Entfernen alter Einträge abgelehnt; letztes aktives Gerät nicht widerrufbar; Fork-Erkennung; `EpochKeyGrant` an Geräteliste/Digest und Empfänger gebunden; `apply_epoch_update` prüft Grant/Snapshot und rollt Schlüssel/Items/Folders/Attachments (bis auf F-03) zurück.
- **Sync-Import:** Signaturprüfung gegen aktive Geräteliste vor Entschlüsselung/Merge; Routing-Metadaten (Vault-ID, Epoche, Sender) gebunden; strikte CBOR-/Größenlimits; Tombstones/CRDT-Merge verhindern stilles LWW; Sync-Store verschlüsselt Identität/Docs/Blobs mit abgeleiteten Keys und Root-Key-Verifier.
- **Import:** Bitwarden-EncString prüft HMAC-SHA256 vor AES-CBC-Entschlüsselung (kein Padding-Oracle); KDF-Parameter begrenzt; 1PUX-Größenlimits und kein Pfad-Extrahieren; Importer behandeln Eingaben als untrusted; Parser-Robustheitstests.
- **Desktop:** strikte CSP, keine externen Ressourcen, nur `core:default`-Capability, native Dateidialoge im Rust-Host; keine Vault-Schlüssel in `settings.json`/`sync.db`; Tray-Fehlerlogging ohne Vault-Inhalte; Debug-Ausgaben von Modell-/Detailtypen redigieren Klartext/Geheimnisse.

## 5. Empfohlene Reihenfolge (Stand der Behebung)

1. **F-01 und F-02 beheben** (Pairing-Bindung + Commitment-Reveal) und Negativtests ergänzen; danach Pairing-Format versionieren. – **Erledigt.**
2. **F-03/F-04/F-05 beheben** (atomarer Epoch-Rollback, authentisierte Sync-Antwort/Peer-Lernen, Rollback-Schutz Sync-Store). – **Erledigt.**
3. **F-06/F-07/F-08/F-09/F-10 beheben** (Container-Manifest, Blob-Größen/Streaming, Importbudgets, atomare Dateischreibweise/Rechte, Zeroize-Hygiene). – **Erledigt.**
4. **F-11 bis F-16** im Zuge der Format-/Spec-Bereinigung schließen; `crypto-spec.md`, `sync-protocol.md`, `vault-format.md` und Golden Vectors aktualisieren. – **Erledigt.**
5. ~~Unabhängiges externes Krypto-/Protokoll-Review beauftragen~~ – **Entscheidung vom 19. Dezember 2026: kein externes Audit; stattdessen interne/KI-gestützte Tiefenprüfung ([`2026-12-19-internal-deep-review.md`](2026-12-19-internal-deep-review.md)) und dokumentiertes Restrisiko; danach interner Format-Freeze und M4/WASM-Vorbereitung.**

## 6. Behebungsstand (19. Dezember 2026)

| Finding | Status | Umsetzung / Nachweis |
|---|---|---|
| F-01 | Behoben | `PendingJoiner` pinnt Einladungsangebot; Reveal-Antwort und Pairing-Bundle werden bytegenau gegen erwartete Offers geprüft; Commitment + Offer-Pinning in `safeky-p2p-iroh`. |
| F-02 | Behoben | Commitment-Reveal vor Angebots-Offenbarung (`pairing_offer_commitment` in `safeky-p2p`, Pair-Frames 0=Commit / 1=Reveal / 2=Bundle); SAS-Grinding ausgeschlossen; Pairing-Tests angepasst. |
| F-03 | Behoben | `apply_epoch_update` sichert/restauriert `device_list` bei Fehlern; Test prüft Digest nach fehlgeschlagenem Update. |
| F-04 | Behoben | Sync-Bundle-Envelope mit Gerätesignatur (`CTX_SYNC_BUNDLE`, `sync-bundle`-Signatur); `verify_bundle_from_peer` prüft Sender/Signatur vor Antwort und Peer-Lernen; `handle_sync_frame` nutzt dies vor jedem Zweig. |
| F-05 | Behoben (mit Restrisiko dokumentiert) | SQLite-Store v3 versiegelt Geräteliste mit RootKey-Subkey und AAD `vault_id‖epoch`; Laden prüft lokale aktive Geräte-ID/Identität; vollständiger Rollback von Vault+Store gemeinsam bleibt als inhärentes lokales Speicher-Rollback-Risiko im Threat Model dokumentiert. |
| F-06 | Behoben | Authentisiertes Vault-Manifest (`safeky-manifest-v1`) mit SHA-512-Digest über Header, Meta, Items und Attachments; Manifest/Attachments Pflicht; Negativtest für Record-Löschung; Golden Vector aktualisiert; Doku in `vault-format.md`. |
| F-07 | Behoben | Limits konsistent: 16 MiB pro Anhang, 64 MiB gesamt pro Vault, 32 MiB pro Import, Bundle ≤ 80 MiB, Transport-Frame ≤ 96 MiB; Prüfung in Vault/Backend/Sync-Store/Export mit klaren Fehlern. |
| F-08 | Behoben | KDF-Arbeitsbudgets (Bitwarden: PBKDF2 ≤ 2 Mio., Argon2 ≤ 512 MiB, 2..20 Iterationen, p ≤ 8, Speicher×Iterationen ≤ 4096; Vault: 512 MiB, t ≤ 16, p ≤ 8, m×t ≤ 4.194.304); Importdateien ≤ 320 MiB, KDBX-/1PUX-Anhänge 16/32 MiB; KDBX-Parser-Panics via `catch_unwind` abgefangen. |
| F-09 | Behoben | `atomic_write` erstellt Temp-Datei mit `0600` (Unix) vor dem Schreiben, nutzt `sync_all`, atomaren `fs::rename` (Unix und Windows), Verzeichnis-`fsync` (Unix) und setzt Rechte vor/nach dem Schreiben. |
| F-10 | Behoben (mit Restrisiko) | `Item`/`Value` und `SyncNode` zeroizen Klartextfelder/Anhangsblobs beim Drop; Vault-Anhänge in `Zeroizing`; Recovery-Temp-Puffer zeroized; sensible Tauri-Command-Argumente in `Zeroizing` gewrappt. OS-/Crash-Dump-Restrisiko bleibt außerhalb des Schutzumfangs. |
| F-11 | Behoben | Ablaufprüfung in `SyncNode::accept_joiner`, `PairingBundle::create/open`, `confirm_pairing` sowie beim Bundle-Fetch; Tests für abgelaufene Einladung. |
| F-12 | Behoben | `parse_frame` begrenzt Felder auf 8 vor dem Sammeln; `PairingInvite::decode` begrenzt Größe (64 KiB) und Adresshinweise (16); Importdateigrößen begrenzt. |
| F-13 | Behoben | Mindest-Passphrasenlänge 12 zentral im Vault-Core; `Argon2Params::calibrated()` mit gecachtem 0,75-s-Ziel und Grenzen 3..16; Desktop/CLI nutzen Kalibrierung; Desktop re-wrappt schwächere KDF-Parameter beim Entsperren. |
| F-14 | Behoben | `crypto-spec.md`, `sync-protocol.md`, `vault-format.md`, `import-export.md`, `threat-model.md` an Implementierung/Golden Vectors angeglichen (AADs, implizite ML-KEM-Rejection, Bundle-Inhalte, Manifest, Limits, Commitment-Reveal). |
| F-15 | Behoben | Joiner- und Inviter-UI verlangen Eingabe der 8-stelligen SAS (kein Ein-Klick-Auto-Confirm); `join_confirm(sas)` prüft serverseitig gegen die Sitzung. |
| F-16 | Behoben (Trust-Boundary geklärt) | `prune_tombstones` ist als ausdrücklich vertrauensabhängige, nicht automatisch aufgerufene Funktion dokumentiert; Threat Model präzisiert: aktive gepaarte Geräte werden für Peer-Kontexte als ehrlich angenommen, Produktionspfade bereinigen nicht automatisch. |
| F-17 | Info / akzeptiert | Transport-Schlüssel in `settings.json` bleibt dokumentiertes Restrisiko (keine Vault-Entschlüsselung; Endpoint-Impersonation/DoS denkbar). |

> **Hinweis:** Ein externes, unabhängiges Krypto-/Protokoll-Audit wurde bewusst nicht beauftragt (Entscheidung vom 19. Dezember 2026). Die Behebung der Findings, die vertiefte interne Tiefenprüfung und das akzeptierte Restrisiko sind in [`2026-12-19-internal-deep-review.md`](2026-12-19-internal-deep-review.md) dokumentiert; sie ersetzen keine unabhängige Prüfung.

## 7. Grenzen dieses Reviews

- Keine unabhängige kryptografische Analyse der Hybrid-Kombiner gegen X-Wing/HPKE-Standards; nur Konsistenzprüfung gegen die eigene Spezifikation. Die vertiefte Einordnung (inkl. ACVP-KATs und Referenzvektoren) steht in [`2026-12-19-internal-deep-review.md`](2026-12-19-internal-deep-review.md).
- Keine Prüfung der Implementierungen in `ml-kem`/`ml-dsa`/`ed25519-dalek`/`x25519-dalek` auf Side Channels oder FIPS-203/204-Konformität; `ml-kem` ist laut eigenem Hinweis nicht unabhängig auditiert (die Tiefenprüfung ergänzt ACVP-KATs, keine Zertifizierung).
- Keine dynamische Netzwerk-/Cross-NAT-/Relay-/WebView-Penetrationsprüfung; keine Browser-/Android-/Passkey-Provider-Prüfung (noch nicht implementiert).
- Keine vollständige STRIDE-Analyse aller künftigen Plattformen (M4–M7) und keine Lieferketten-/Build-Reproduzierbarkeitsprüfung.
- Die Bewertung basiert auf dem Code- und Doku-Stand vom 19. Dezember 2026; nach Änderungen ist ein erneutes Review erforderlich. Die Entscheidung gegen ein externes Audit und die daraus folgenden Restrisiken sind bewusst akzeptiert.
