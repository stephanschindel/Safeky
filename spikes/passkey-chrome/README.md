<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Spike: Chrome `webAuthenticationProxy`

Ziel: Prüfen, ob eine Manifest-V3-Extension den `chrome.webAuthenticationProxy`-Pfad auf Chrome 115+ anhängen kann und `create`-/`get`-Anfragen als Events erhält.

## Bestandteile

- `extension/` – minimale Extension, die die API anhängt, Anfragen protokolliert und ablehnt, damit Chrome auf den nativen Passkey-Dialog zurückfällt.
- `test-rp.html` / `test-rp.js` – lokale Testseite (muss über `http://localhost` ausgeliefert werden, nicht `file://`).

## Manueller Test

1. Testseite lokal ausliefern, z. B. `python -m http.server 8080` im Ordner `spikes/passkey-chrome` und `http://localhost:8080/test-rp.html` öffnen.
2. In Chrome `chrome://extensions` öffnen, Entwicklermodus aktivieren, „Entpackte Erweiterung laden“ und `spikes/passkey-chrome/extension` auswählen.
3. Extension-Popup öffnen und „Anhängen“ klicken. Alternativ den Service-Worker-Log in `chrome://extensions` prüfen.
4. Auf der Testseite „Passkey erstellen“ oder „Passkey verwenden“ klicken.
5. Erwartetes Ergebnis: Die Extension protokolliert `[safeky-spike] create request …` bzw. `get request …`; anschließend zeigt Chrome den nativen Passkey-Dialog.

## Status

- **Implementiert:** Extension-Skelett und Testseite.
- **Offen:** Automatisierter Durchlauf mit steuerbarem Chromium/Chrome und Beobachtung der Service-Worker-Konsole. Der Spike ersetzt keine echte Passkey-Erstellung; er prüft nur die Event-Anbindung.
