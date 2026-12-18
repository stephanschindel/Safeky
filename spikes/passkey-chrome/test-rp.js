// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";

const logElement = document.getElementById("log");

function log(...args) {
  const line = args.map((value) => (typeof value === "string" ? value : JSON.stringify(value))).join(" ");
  logElement.textContent += `${line}\n`;
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

document.getElementById("create").addEventListener("click", async () => {
  try {
    const publicKey = {
      challenge: randomBytes(32),
      rp: { name: "Safeky Spike", id: "localhost" },
      user: {
        id: randomBytes(16),
        name: "spike@example.invalid",
        displayName: "Safeky Spike",
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      timeout: 30000,
      attestation: "none",
    };
    log("create request gestartet");
    const credential = await navigator.credentials.create({ publicKey });
    log("create Antwort", { id: credential?.id, type: credential?.type });
  } catch (error) {
    log("create Fehler", { name: error?.name, message: error?.message });
  }
});

document.getElementById("get").addEventListener("click", async () => {
  try {
    const publicKey = {
      challenge: randomBytes(32),
      rpId: "localhost",
      userVerification: "required",
      timeout: 30000,
    };
    log("get request gestartet");
    const credential = await navigator.credentials.get({ publicKey });
    log("get Antwort", { id: credential?.id, type: credential?.type });
  } catch (error) {
    log("get Fehler", { name: error?.name, message: error?.message });
  }
});
