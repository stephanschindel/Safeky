// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";

const api = chrome.webAuthenticationProxy;
const status = document.getElementById("status");

function setStatus(text) {
  status.textContent = text;
}

if (!api) {
  setStatus("chrome.webAuthenticationProxy ist nicht verfügbar.");
} else {
  setStatus("API verfügbar. Bereit zum Anhängen.");
}

document.getElementById("attach").addEventListener("click", async () => {
  try {
    await api.attach();
    setStatus("Angehängt. WebAuthn-Anfragen werden protokolliert und abgelehnt.");
  } catch (error) {
    setStatus(`Anhängen fehlgeschlagen: ${error}`);
  }
});

document.getElementById("detach").addEventListener("click", async () => {
  try {
    await api.detach();
    setStatus("Gelöst.");
  } catch (error) {
    setStatus(`Lösen fehlgeschlagen: ${error}`);
  }
});
