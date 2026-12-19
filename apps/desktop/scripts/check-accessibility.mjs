// SPDX-License-Identifier: GPL-3.0-or-later
// Static accessibility guardrails for the desktop UI.
// This complements the WCAG contrast check and does not replace a formal audit.
// Usage: node scripts/check-accessibility.mjs

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const html = readFileSync(join(root, "ui", "index.html"), "utf8");
const css = readFileSync(join(root, "ui", "style.css"), "utf8");
const js = readFileSync(join(root, "ui", "app.js"), "utf8");

const checks = [
  ["html has lang attribute", /<html[^>]*\blang="de"/.test(html)],
  ["viewport meta present", /<meta[^>]*name="viewport"/.test(html)],
  ["main screen is a polite live region", /id="screen"[^>]*aria-live="polite"/.test(html)],
  ["toast uses role=status", /id="toast"[^>]*role="status"/.test(html)],
  ["no inline script blocks", !/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)],
  ["visible focus indicator defined", css.includes(":focus-visible")],
  ["focus outline is not removed globally", !/outline\s*:\s*(none|0)\b/.test(css)],
  ["prefers-reduced-motion respected", css.includes("prefers-reduced-motion")],
  [
    "all three explicit color schemes defined",
    ["light", "dark", "high-contrast"].every((theme) =>
      new RegExp(`body\\[data-theme="${theme}"\\]`).test(css),
    ),
  ],
  ["modals expose dialog semantics", /\brole:\s*"dialog"/.test(js)],
  ["modals set aria-modal", js.includes('"aria-modal": "true"')],
  ["modals are labelled", js.includes('"aria-label": title')],
];

let failed = 0;
for (const [name, ok] of checks) {
  if (!ok) failed += 1;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}`);
}
if (failed > 0) {
  console.error(`${failed} accessibility guardrail(s) failed`);
  process.exit(1);
}
console.log(`All ${checks.length} static accessibility guardrails passed.`);
