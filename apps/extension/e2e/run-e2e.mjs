// SPDX-License-Identifier: GPL-3.0-or-later
// Browser E2E tests for the Safeky extension using a Chromium-based browser
// (Chrome or Edge) via playwright-core. Run `npm run build` first, then
// `npm run test:e2e` (optionally SAFEKY_E2E_BROWSER=/path/to/chrome|msedge).

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const extensionPath = path.join(extensionDir, "dist", "chrome");
const EXTENSION_ID = "nfdodkannkkkbcpgnomhmaefioiplide";

const browserCandidates = [
  process.env.SAFEKY_E2E_BROWSER,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].filter(Boolean);

const browserPath = browserCandidates.find((candidate) => existsSync(candidate));
if (!browserPath) {
  console.error("No Chromium-based browser found; set SAFEKY_E2E_BROWSER.");
  process.exit(1);
}
if (!existsSync(path.join(extensionPath, "manifest.json"))) {
  console.error("dist/chrome missing; run `npm run build` first.");
  process.exit(1);
}

const testHtml = `<!doctype html>
<html lang="de"><head><meta charset="utf-8"><title>Safeky E2E Login</title></head>
<body>
<form id="login-form" action="/submitted" method="post">
  <label>E-Mail <input id="username" name="username" type="email" autocomplete="username"></label>
  <label>Passwort <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <label>OTP <input id="otp" name="otp" type="text" autocomplete="one-time-code"></label>
  <button type="submit">Anmelden</button>
</form>
<script>
  document.getElementById("login-form").addEventListener("submit", (event) => event.preventDefault());
</script>
</body></html>`;

const server = createServer((request, response) => {
  response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  response.end(testHtml);
});

function listen() {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

async function sendFromExtensionPage(page, message) {
  return await page.evaluate(async (request) => {
    return await chrome.runtime.sendMessage(request);
  }, message);
}

async function expectOk(page, message) {
  const response = await sendFromExtensionPage(page, message);
  if (!response || response.ok !== true) {
    throw new Error(`background request ${message.type} failed: ${JSON.stringify(response)}`);
  }
  return response.data;
}

const port = await listen();
const baseUrl = `http://localhost:${port}`;
const userDataDir = mkdtempSync(path.join(os.tmpdir(), "safeky-e2e-"));
const context = await chromium.launchPersistentContext(userDataDir, {
  executablePath: browserPath,
  headless: true,
  args: [
    `--disable-extensions-except=${extensionPath}`,
    `--load-extension=${extensionPath}`,
    "--no-first-run",
    "--no-default-browser-check",
  ],
});

let serviceWorker = context.serviceWorkers()[0];
if (!serviceWorker) {
  serviceWorker = await context.waitForEvent("serviceworker", { timeout: 15000 });
}
assert.ok(
  serviceWorker.url().startsWith(`chrome-extension://${EXTENSION_ID}/`),
  `unexpected extension id: ${serviceWorker.url()}`,
);

const errors = [];
context.on("weberror", (webError) => errors.push(String(webError.error())));

try {
  // 1. Popup onboarding: create vault, show recovery code, confirm, export backup.
  const popup = await context.newPage();
  popup.on("pageerror", (error) => errors.push(`popup: ${error.message}`));
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await popup.waitForSelector("#screen-setup:not([hidden])", { timeout: 15000 });
  await popup.fill("#create-name", "E2E Vault");
  await popup.fill("#create-passphrase", "correct horse battery staple");
  await popup.fill("#create-passphrase-confirm", "correct horse battery staple");
  await popup.click("#create-form button[type=submit]");
  await popup.waitForSelector("#recovery-panel:not([hidden])", { timeout: 60000 });
  const recoveryCode = (await popup.textContent("#recovery-code"))?.trim() ?? "";
  assert.equal(recoveryCode.split("-").length, 17);
  await popup.click("#confirm-recovery");
  await popup.waitForSelector("#screen-vault:not([hidden])", { timeout: 15000 });
  assert.equal((await popup.textContent("#vault-name"))?.trim(), "E2E Vault");

  const downloadPromise = popup.waitForEvent("download", { timeout: 15000 });
  await popup.click("#backup-panel summary");
  await popup.click("#export-backup");
  const download = await downloadPromise;
  assert.match(download.suggestedFilename(), /^safeky-backup-.*\.safeky$/);

  // Theme switch persists in settings UI.
  await popup.selectOption("#theme-select", "high-contrast");
  const popupTheme = await popup.getAttribute("html", "data-theme");
  assert.equal(popupTheme, "high-contrast");

  // 2. Save login for local test page via background, match, fill, TOTP autofill.
  const loginPage = await context.newPage();
  loginPage.on("pageerror", (error) => errors.push(`loginPage: ${error.message}`));
  await loginPage.goto(`${baseUrl}/login`);
  await loginPage.bringToFront();
  const tabId = await popup.evaluate(async (targetUrl) => {
    const tabs = await chrome.tabs.query({});
    return tabs.find((tab) => tab.url === targetUrl)?.id;
  }, `${baseUrl}/login`);
  assert.equal(typeof tabId, "number");

  const saved = await expectOk(popup, {
    type: "save",
    tabId,
    username: "alice",
    password: "s3cret-pw",
    title: "Example",
    totpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
  });
  assert.equal(saved.username, "alice");
  assert.equal(saved.has_totp, true);

  const matches = await expectOk(popup, { type: "match", tabId });
  assert.equal(matches.length, 1);
  assert.equal(matches[0].username, "alice");
  assert.equal(JSON.stringify(matches).includes("s3cret-pw"), false);
  assert.match(matches[0].totp.code, /^\d{6}$/);

  const fillResult = await expectOk(popup, { type: "fill", tabId, itemId: saved.id });
  assert.equal(fillResult.filled, true);
  assert.equal(fillResult.usernameFilled, true);
  assert.equal(fillResult.passwordFilled, true);
  assert.equal(fillResult.totpFilled, true);
  assert.equal(await loginPage.inputValue("#username"), "alice");
  assert.equal(await loginPage.inputValue("#password"), "s3cret-pw");
  assert.match(await loginPage.inputValue("#otp"), /^\d{6}$/);

  // Wrong-origin security check: a different localhost port must not match.
  const otherLoginPage = await context.newPage();
  const otherPortServer = createServer((request, response) => {
    response.writeHead(200, { "content-type": "text/html" });
    response.end("<html><body>other origin</body></html>");
  });
  const otherPort = await new Promise((resolve) =>
    otherPortServer.listen(0, "127.0.0.1", () => resolve(otherPortServer.address().port)),
  );
  await otherLoginPage.goto(`http://localhost:${otherPort}/login`);
  const otherTabId = await popup.evaluate(async (targetUrl) => {
    const tabs = await chrome.tabs.query({});
    return tabs.find((tab) => tab.url === targetUrl)?.id;
  }, `http://localhost:${otherPort}/login`);
  const otherMatches = await expectOk(popup, { type: "match", tabId: otherTabId });
  assert.equal(otherMatches.length, 0);
  await otherLoginPage.close();
  otherPortServer.close();

  // 3. Form submit capture: candidate is shown without password, can be saved.
  await loginPage.bringToFront();
  await loginPage.evaluate(() => {
    const form = document.getElementById("login-form");
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  // Wait for background to receive the message from the content script.
  await loginPage.waitForTimeout(500);
  const candidate = await expectOk(popup, { type: "getCandidate", tabId });
  assert.ok(candidate, "expected a captured candidate");
  assert.equal(candidate.username, "alice");
  assert.equal(candidate.hasPassword, true);
  assert.equal(JSON.stringify(candidate).includes("s3cret-pw"), false);
  const savedCandidate = await expectOk(popup, {
    type: "saveCandidate",
    tabId,
    title: "Captured Login",
  });
  assert.equal(savedCandidate.title, "Captured Login");
  assert.equal(await expectOk(popup, { type: "getCandidate", tabId }), null);
  const items = await expectOk(popup, { type: "list", query: "" });
  assert.equal(items.length, 1);
  assert.equal(items[0].passkey_count, 0);

  // 4. Passkey provider beta (Chrome/Chromium only): create + get via real WebAuthn.
  const providerStatus = await expectOk(popup, { type: "passkeyProviderStatus" });
  if (providerStatus.supported) {
    const enabled = await expectOk(popup, { type: "setPasskeyProvider", enabled: true });
    assert.equal(enabled.attached, true);
    await loginPage.bringToFront();
    await loginPage.evaluate(() => {
      window.__safekyChallenge = crypto.getRandomValues(new Uint8Array(32));
    });
    const created = await loginPage.evaluate(async () => {
      const credential = await navigator.credentials.create({
        publicKey: {
          rp: { name: "Safeky E2E", id: "localhost" },
          user: {
            id: new TextEncoder().encode("e2e-user-handle"),
            name: "alice",
            displayName: "Alice",
          },
          challenge: window.__safekyChallenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
          timeout: 20000,
        },
      });
      return {
        id: credential.id,
        type: credential.type,
        clientDataJSON: Array.from(new Uint8Array(credential.response.clientDataJSON)),
        attestationObject: Array.from(new Uint8Array(credential.response.attestationObject)),
      };
    });
    assert.equal(created.type, "public-key");
    assert.ok(created.id.length > 10);
    const clientData = JSON.parse(new TextDecoder().decode(new Uint8Array(created.clientDataJSON)));
    assert.equal(clientData.type, "webauthn.create");
    assert.equal(clientData.origin, baseUrl);
    const passkeys = await expectOk(popup, { type: "listPasskeys" });
    assert.equal(passkeys.length, 1);
    assert.equal(passkeys[0].rp_id, "localhost");

    const asserted = await loginPage.evaluate(async (credentialId) => {
      const rawId = Uint8Array.from(
        atob(credentialId.replace(/-/g, "+").replace(/_/g, "/")),
        (char) => char.charCodeAt(0),
      );
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId: "localhost",
          allowCredentials: [{ type: "public-key", id: rawId }],
          userVerification: "preferred",
          timeout: 20000,
        },
      });
      return {
        id: assertion.id,
        signature: Array.from(new Uint8Array(assertion.response.signature)),
        authenticatorData: Array.from(new Uint8Array(assertion.response.authenticatorData)),
      };
    }, created.id);
    assert.equal(asserted.id, created.id);
    assert.ok(asserted.signature.length > 10);
    assert.ok(asserted.authenticatorData.length >= 37);
    const passkeysAfter = await expectOk(popup, { type: "listPasskeys" });
    assert.equal(passkeysAfter[0].sign_count, 1);

    const disabled = await expectOk(popup, { type: "setPasskeyProvider", enabled: false });
    assert.equal(disabled.attached, false);
    console.log("passkey provider E2E: create + get ok");
  } else {
    console.log("passkey provider E2E skipped: browser lacks chrome.webAuthenticationProxy");
  }

  // 5. Export the populated vault again for the restore test below.
  await popup.bringToFront();
  await popup.evaluate(() => {
    const panel = document.getElementById("backup-panel");
    if (panel) panel.open = true;
  });
  const finalDownloadPromise = popup.waitForEvent("download", { timeout: 15000 });
  await popup.click("#export-backup");
  const finalDownload = await finalDownloadPromise;
  const backupPath = await finalDownload.path();
  assert.ok(backupPath && existsSync(backupPath), "backup download path missing");

  // 6. Lock and unlock UI flow.
  await popup.reload();
  await popup.waitForSelector("#screen-vault:not([hidden])", { timeout: 15000 }).catch(async () => {
    // Service worker may have suspended or popup reload starts locked; unlock UI must work.
    await popup.waitForSelector("#screen-locked:not([hidden])", { timeout: 15000 });
    await popup.fill("#unlock-passphrase", "correct horse battery staple");
    await popup.click("#unlock-form button[type=submit]");
    await popup.waitForSelector("#screen-vault:not([hidden])", { timeout: 60000 });
  });
  await popup.click("#lock-button");
  await popup.waitForSelector("#screen-locked:not([hidden])", { timeout: 15000 });
  await popup.fill("#unlock-passphrase", "wrong-passphrase");
  await popup.click("#unlock-form button[type=submit]");
  await popup.waitForSelector("#unlock-error:not([hidden])", { timeout: 60000 });
  await popup.fill("#unlock-passphrase", "correct horse battery staple");
  await popup.click("#unlock-form button[type=submit]");
  await popup.waitForSelector("#screen-vault:not([hidden])", { timeout: 60000 });

  // 6. Options page renders status and theme.
  const options = await context.newPage();
  await options.goto(`chrome-extension://${EXTENSION_ID}/options.html`);
  await options.waitForSelector("#passkey-provider-status");
  const optionsTheme = await options.getAttribute("html", "data-theme");
  assert.equal(optionsTheme, "high-contrast");

  // 7. Restore the encrypted backup in a fresh browser profile via the setup UI.
  const secondUserDataDir = mkdtempSync(path.join(os.tmpdir(), "safeky-e2e-restore-"));
  const secondContext = await chromium.launchPersistentContext(secondUserDataDir, {
    executablePath: browserPath,
    headless: true,
    args: [
      `--disable-extensions-except=${extensionPath}`,
      `--load-extension=${extensionPath}`,
      "--no-first-run",
      "--no-default-browser-check",
    ],
  });
  try {
    let secondWorker = secondContext.serviceWorkers()[0];
    if (!secondWorker) {
      secondWorker = await secondContext.waitForEvent("serviceworker", { timeout: 15000 });
    }
    const restorePage = await secondContext.newPage();
    restorePage.on("pageerror", (error) => errors.push(`restore: ${error.message}`));
    await restorePage.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    await restorePage.waitForSelector("#screen-setup:not([hidden])", { timeout: 15000 });
    await restorePage.click("#setup-import summary");
    await restorePage.setInputFiles("#import-setup-file", backupPath);
    await restorePage.fill("#import-setup-passphrase", "correct horse battery staple");
    await restorePage.click("#import-setup-form button[type=submit]");
    await restorePage.waitForSelector("#screen-vault:not([hidden])", { timeout: 60000 });
    assert.equal((await restorePage.textContent("#vault-name"))?.trim(), "E2E Vault");
    const restoredItems = await expectOk(restorePage, { type: "list", query: "" });
    assert.equal(restoredItems.length, 1);
    assert.equal(restoredItems[0].username, "alice");
    console.log("backup export/import E2E ok");
  } finally {
    await secondContext.close();
  }

  assert.deepEqual(errors, [], `browser page errors: ${errors.join("; ")}`);
  console.log("E2E tests passed:", {
    browser: browserPath,
    extensionId: EXTENSION_ID,
    passkeyProviderSupported: providerStatus.supported,
  });
} finally {
  await context.close();
  server.close();
}
