// SPDX-License-Identifier: GPL-3.0-or-later
// Smoke test for the actual wasm32 build via the wasm-bindgen glue in Node.
// Usage: node scripts/wasm-smoke.mjs (after wasm-bindgen generated src/generated/safeky_wasm)

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { WasmVault } from "../src/generated/safeky_wasm/safeky_wasm.js";

const wasmBytes = await readFile(
  new URL("../src/generated/safeky_wasm/safeky_wasm_bg.wasm", import.meta.url),
);
await init({ module_or_path: wasmBytes });

const passphrase = "correct horse battery staple";
const now = 1_700_000_000n;

const vault = new WasmVault();
const created = JSON.parse(vault.create(passphrase, "WASM Smoke"));
assert.equal(created.summary.name, "WASM Smoke");
assert.equal(created.recovery_code.split("-").length, 17);
assert.equal(vault.is_unlocked(), true);

const saved = JSON.parse(
  vault.save_login("https://example.com/login", "alice", "wasm-secret", "Example", now),
);
assert.equal(saved.title, "Example");
assert.equal(saved.username, "alice");

vault.set_totp(saved.id, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "sha1", 6, 30, 59n);
const matches = JSON.parse(vault.match_logins("https://example.com/other", 59n));
assert.equal(matches.length, 1);
assert.equal(matches[0].username, "alice");
assert.equal(matches[0].totp.code, "287082");
assert.equal(JSON.stringify(matches).includes("wasm-secret"), false);

const credentials = JSON.parse(vault.get_credentials(saved.id, 59n));
assert.equal(credentials.password, "wasm-secret");
assert.equal(credentials.totp.code, "287082");

const passkey = JSON.parse(
  vault.webauthn_create(
    "https://example.com/login",
    JSON.stringify({
      rp: { name: "Example", id: "example.com" },
      user: { id: "YWxpY2U", name: "alice", displayName: "Alice" },
      challenge: "Y2hhbGxlbmdlLTE",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [],
    }),
    100n,
  ),
);
assert.equal(passkey.type, "public-key");
const passkeys = JSON.parse(vault.list_passkeys());
assert.equal(passkeys.length, 1);
assert.equal(passkeys[0].rp_id, "example.com");
const assertion = JSON.parse(
  vault.webauthn_get(
    "https://example.com/login",
    JSON.stringify({
      challenge: "Y2hhbGxlbmdlLTI",
      rpId: "example.com",
      allowCredentials: [{ type: "public-key", id: passkey.id }],
    }),
    101n,
  ),
);
assert.equal(assertion.id, passkey.id);
assert.equal(assertion.response.authenticatorData.length > 0, true);

const backup = vault.export_backup();
assert.equal(backup instanceof Uint8Array, true);
assert.equal(Buffer.from(backup).includes(Buffer.from("wasm-secret")), false);

const restored = new WasmVault();
const summary = JSON.parse(restored.unlock(backup, passphrase));
assert.equal(summary.item_count, 1);
const items = JSON.parse(restored.list_items("alice"));
assert.equal(items.length, 1);
assert.equal(items[0].passkey_count, 1);
assert.equal(JSON.parse(restored.list_passkeys()).length, 1);
restored.lock();
assert.equal(restored.is_unlocked(), false);
assert.throws(() => restored.list_items(""));

vault.free();
restored.free();
console.log("wasm smoke test passed");
