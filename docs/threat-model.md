<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Bedrohungsmodell (Entwurf)

- **Status:** Entwurf v0.1 – M0-Arbeitsergebnis; interne Sicherheits-/Tiefenprüfung erfolgt, externes Audit bewusst nicht beauftragt (Restrisiko dokumentiert und akzeptiert)
- **Stand:** 18. Dezember 2026
- **Bezug:** [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crypto-spec.md`](crypto-spec.md), [`sync-protocol.md`](sync-protocol.md), [`ROADMAP.md`](ROADMAP.md)

Dieses Dokument beschreibt, wovor Safeky schützen soll, welche Angreifer angenommen werden und welche Risiken bewusst außerhalb des Schutzumfangs liegen. Es ist ein Entwurf und wird in M0 durch ein strukturiertes Review ergänzt.

## 1. Assets

| Asset | Schutzbedarf |
|---|---|
| Gespeicherte Zugangsdaten (Passwörter, Benutzernamen, URLs, Notizen, Karten, Identitäten) | Vertraulichkeit, Integrität, Verfügbarkeit |
| Passkey-Private-Keys | Vertraulichkeit, Integrität; Missbrauch ermöglicht Kontoübernahme |
| TOTP-Secrets | Vertraulichkeit, Integrität |
| Anhänge | Vertraulichkeit, Integrität |
| Master-Passphrase, KEK, RootKey, VaultKey, ItemKeys, AttachmentKeys | Höchste Vertraulichkeit |
| Geräte-Identitätsschlüssel | Vertraulichkeit, Integrität; Basis für Pairing und Sync-Vertrauen |
| Recovery-Code, `.safeky`-Backups | Höchste Vertraulichkeit; Wiederherstellung |
| Klartext im Arbeitsspeicher und in der UI | Vertraulichkeit, kurze Lebensdauer |
| Metadaten (Geräteanzahl, Item-Anzahl, Größen, Zeitpunkte, IP-Adressen beim Relay) | Eingeschränkte Vertraulichkeit |
| Verfügbarkeit des Vaults und der Geräte | Hoch |

## 2. Angreifer und Fähigkeiten

| Angreifer | Fähigkeiten |
|---|---|
| **Netzwerkangreifer** | Abhören, Verändern, Verzögern, Wiederholen von Nachrichten; heute Aufzeichnung für spätere Quantenangriffe (Harvest-now-decrypt-later) |
| **Neugieriger/bösartiger Relay-Betreiber** | Sieht Verbindungsmetadaten, kann Verkehr verwerfen oder blockieren, aber keine transportverschlüsselten Pakete lesen |
| **Dieb eines gesperrten Geräts** | Physischer Zugriff auf lokale Datenbank, Backups, Tastenanschläge außerhalb der App; kein Wissen der Master-Passphrase |
| **Dieb eines entsperrten Geräts / Malware auf dem Endgerät** | Kann Klartext und Schlüssel im laufenden Prozess potenziell auslesen; Keylogger, Screenshots, Debugger |
| **Widerrufenes oder kompromittiertes Gerät** | Besitzt alte Schlüssel und Daten; versucht, wieder Sync-Zugang zu erhalten oder neue Daten zu entschlüsseln |
| **Bösartiger Peer / gefälschte Einladung** | Versucht, sich als Bestands- oder neues Gerät auszugeben, Schlüssel zu substituieren oder ungültige Records einzuspeisen |
| **Bösartige Website / iframe / Phishing** | Versucht, Autofill oder Passkey-Provider zur Preisgabe von Credentials zu bewegen |
| **Bösartige Importdatei** | Ausnutzung von Parsern (Speicher, Zip-Bombs, Path Traversal, Endlosschleifen) oder Einschleusen manipulierter Daten |
| **Supply-Chain-Angreifer** | Kompromittierte Crates, Build-Werkzeuge, Updates, Browser-Store-Pakete oder CI |
| **Lokaler Angreifer auf gemeinsam genutztem Rechner** | Andere Benutzerkonten, Prozesse, Zwischenablage, Crash-Dumps, Temp-Dateien |
| **Koersion / rechtlicher Zwang** | Nutzer wird zur Herausgabe von Passphrase oder Entsperrung gezwungen |

## 3. Trust Boundaries und Annahmen

| Grenze | Annahme |
|---|---|
| Betriebssystem und Gerät | Das OS stellt CSPRNG, Speicherschutz, Dateirechte, Code-Signaturprüfung und WebView-Sicherheitsupdates bereit. Ein vollständig kompromittiertes OS beim Entsperren ist außerhalb des Schutzumfangs. |
| Browser / WebView | Der Browser bzw. die System-WebView schützt die Extension-/WebView-Isolation. XSS oder eine WebView-0day kann Geheimnisse im laufenden UI-Kontext gefährden. |
| Rust-Core | Speichersicherheit durch Rust, aber keine formale Verifikation; `unsafe`-Code wird minimiert und geprüft. |
| Krypto-Bibliotheken | Werden als vertrauenswürdig angenommen, sind aber Teil der Supply Chain und benötigen Testvektoren und Versionspinning. Sie sind nicht extern auditiert; Known-Answer-Tests (u. a. NIST ACVP FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512) prüfen die verwendeten Pfade, ersetzen aber kein Audit. Das Restrisiko ohne unabhängiges Audit ist bewusst akzeptiert und in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md) dokumentiert. |
| Relay | Wird als ehrlich-neugierig und potenziell verfügbarkeitsfeindlich behandelt. Keine Vertraulichkeit hängt vom Relay. |
| Gepaarte Geräte | Sind nach erfolgreicher Paarung mit SAS vertrauenswürdig. Ein kompromittiertes Paar-Gerät kann Änderungen einbringen; es kann keine verschlüsselten Inhalte anderer Geräte ohne Schlüssel lesen, besitzt aber den RootKey. Peer-Kontexte für Tombstone-Bereinigung gelten nur als ehrliche Aussage eines aktiven gepaarten Geräts; die automatische Bereinigung ist deshalb in Produktionspfaden nicht aktiv und erfordert diese Trust-Boundary-Annahme. |
| Nutzer:innen | Wählen eine ausreichend starke Master-Passphrase, bewahren Recovery-Code und Backups sicher auf und prüfen SAS-Codes bei der Paarung. |
| Kein Server | Es gibt keine zentrale Instanz, die Konten sperren, Daten wiederherstellen oder Backups vorhalten kann. |

## 4. Bedrohungen und Maßnahmen

| Bedrohung | Auswirkung | Maßnahmen | Restrisiko |
|---|---|---|---|
| Relay oder Netzwerk liest Vault-Inhalte | Verlust aller Geheimnisse | Ende-zu-Ende-Verschlüsselung der Payloads, Zero Knowledge, Transportverschlüsselung | Metadaten (Zeit, Größe, IP) bleiben sichtbar |
| Harvest-now-decrypt-later | Spätere Entschlüsselung aufgezeichneter Schlüsselaustausche | Hybride KEM (X25519 + ML-KEM-768), 256-Bit-AEAD | Master-Passphrase-Entropie und Endgerät bleiben angreifbar |
| Offline-Brute-Force gegen Backup oder gestohlenes Gerät | Passphrase-Knacken | Argon2id mit kalibrierten Parametern, starke Passphrase-Anforderungen, optionaler Recovery-Code | Schwache Passphrasen bleiben knackbar |
| Dieb eines gesperrten Geräts / lokaler Datei-Rollback | Offline-Angriff auf lokale Daten und Rollback auf ältere, gültig signierte Zustände | Verschlüsselte Speicherung, KEK nicht gespeichert, Auto-Lock, Geräteliste und Sync-Store-Daten mit RootKey/VaultKey gebunden (v3-Store), Manifest im Vault-Container, Prüfung der lokalen Geräte-ID gegen die Geräteliste | Vollständiges Rollback von Vault-Datei und Sync-Store gemeinsam auf einen alten konsistenten Stand lässt sich ohne OS-monotone/TPM-Speicherung nicht verhindern; lokale Dateirechte auf Windows hängen von Benutzer-ACLs ab |
| Verlust eines entsperrten Geräts | Direkter Zugriff auf Vault | Auto-Lock, kein Klartext in Logs, Clipboard-Schutz, Widerruf | Bereits entsperrter Zustand ist exponiert |
| Widerrufenes Gerät versucht weiter Zugriff | Neue Daten könnten mitgelesen werden | Signierte Geräteliste, Epochen-Rotation von RootKey/VaultKey/ItemKeys, Neuverschlüsselung | Alte Daten auf dem Gerät bleiben; Gerät mit RootKey kann vor Widerruf Änderungen synchronisiert haben |
| Man-in-the-Middle bei der Paarung | Angreifer erhält RootKey | QR-basierte Einladung, hybride KEM, SAS auf beiden Geräten, Commitment-Reveal, einmalige Einladung | Nutzer bestätigt SAS unachtsam; bösartiges Bestandsgerät |
| Manipulierte oder wiederholte Sync-Records | Datenkorruption, Replay, Konflikte | Hybride Signaturen, kausale Metadaten, State-Digest, idempotenter Merge, Größenlimits | Logikfehler im Merge; bösartiger Paar-Peer |
| Gleichzeitige Offline-Änderungen | Datenverlust bei stillem LWW | Multi-Value-Register, Konflikt-UI, Tombstones | Nutzer entscheidet sich für den „falschen“ Konfliktwert |
| Autofill auf Phishing-Seite | Preisgabe von Zugangsdaten | Strikte Origin-/RP-Prüfung, Public-Suffix-Liste, Top-Level-Origin, keine Autofill auf HTTP, Nutzer-Geste | Same-Site-/IDN-Lookalikes; Nutzer ignoriert Warnung |
| Bösartiger Passkey-Aufruf | Signatur für falsche RP / falsches Konto | RP-ID- und Origin-Prüfung, `clientDataHash`, User Verification/User Presence, Credential-Bindung | Fehler in Provider-Implementierung |
| XSS / WebView-Kompromittierung | Zugriff auf UI und entsperrte Daten | Keine externen Webinhalte, strikte CSP, minimale Tauri-Capabilities, Native-Messaging-Validierung, Rust-Core hält Secrets | 0-day im WebView/OS |
| Native-Messaging-Spoofing | Extension oder fremder Prozess ruft Broker | feste Extension-ID/Origin-Prüfung, authentifizierte IPC mit Peer-Prüfung, keine offenen Ports | Kompromittierter Browser-Prozess |
| Secrets in Logs, Crash-Reports, Clipboard | Preisgabe | Redaction, keine Telemetrie mit Secrets, Clipboard-Auto-Clear, Zeroize, Deaktivieren von Crash-Dumps mit Speicherinhalten | Zwischenablage kann von anderen Prozessen gelesen werden |
| Bösartige Importdatei | Code-Ausführung, Speicher-Exhaustion, Datenkorruption | Parser in Rust, Größen-/Tiefenlimits, keine Pfad-/Zip-Extraktion in Ziele, Fuzzing, Staging-Import | Parser-Logikfehler |
| Supply-Chain-Angriff | Kompromittierte Binaries oder Schlüsselabfluss | Lockfiles, `cargo-deny`, `cargo-vet`/Review, SBOM, reproduzierbare Builds, signierte Releases, minimierte Abhängigkeiten | Kompromittiertes Build-System oder Maintainer-Konto |
| Geräteverlust ohne Backup/Recovery | Dauerhafter Datenverlust | Backup-Erinnerungen, Recovery-Code-Onboarding, getesteter Restore | Nutzer bewahrt beides nicht auf |
| Koersion | Herausgabe des Vaults | Keine technische Gegenmaßnahme versprochen; optional später separate „Decoy“-/Notfallkonzepte | Außerhalb des v1.0-Schutzumfangs |

## 5. Bewusst außerhalb des Schutzumfangs

- Kompromittiertes Betriebssystem, Malware oder Keylogger mit denselben Rechten wie Safeky, während der Vault entsperrt ist.
- Böswillige Hardware, Evil-Maid-Angriffe, Kaltstart-/RAM-Angriffe, Seitenkanäle auf physischer Ebene.
- Kompromittierte Browser, WebView- oder OS-Updates ohne Safeky-spezifische Schwachstelle.
- Nutzer:innen, die Master-Passphrase, Recovery-Code und Backups nicht sichern.
- Juristischer Zwang, Koersion oder Diebstahl des entsperrten Geräts.
- Verkehrsanalyse, die aus Zeitpunkt und Größe Rückschlüsse zieht.
- Passkey-WebAuthn-Signaturen sind heute klassisch (ES256/EdDSA/RS256) und nicht post-quantum-sicher; geschützt wird nur der Private Key im Vault.
- Das Löschen bereits kopierter Daten auf widerrufenen Geräten.

## 6. Offene Punkte für M0

1. Vollständige STRIDE-Analyse pro Vertrauensgrenze (Desktop, Android, Extension, OS-Provider, Relay, Import, Update).
2. Konkrete Analyse von Missbrauchsszenarien für Autofill und Passkey-Provider (einschließlich iframe, Redirects, IDN, Punycode).
3. Bedrohungen durch Native-Messaging-Manifeste und lokale Broker-IPC auf Windows/macOS/Linux.
4. Analyse der Memory-Hygiene in WASM, Kotlin und System-WebView; Festlegung realistischer Zusagen.
5. Bewertung von Metadatenlecks in Sync-Zusammenfassungen (Item-Anzahl, Änderungsfrequenz, Geräte-IDs).
6. Wiederherstellungs- und Notfallkonzept (Recovery-Code, Backup-Format, verlorene Geräte).
7. Supply-Chain- und Release-Prozess inklusive reproduzierbarer Builds, Signierung und Store-Anforderungen.
8. Bedrohungsmodell für den optionalen Briefkasten (Post-1.0) und für eine mögliche iOS-App.

## 7. Referenzen

- [`ARCHITECTURE.md`](ARCHITECTURE.md)
- [`crypto-spec.md`](crypto-spec.md)
- [`sync-protocol.md`](sync-protocol.md)
- [`ROADMAP.md`](ROADMAP.md)
