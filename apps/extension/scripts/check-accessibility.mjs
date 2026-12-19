// SPDX-License-Identifier: GPL-3.0-or-later
// Static accessibility guardrails for the extension popup/options UI.
// Usage: node scripts/check-accessibility.mjs

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const popup = readFileSync(path.join(root, "public", "popup.html"), "utf8");
const options = readFileSync(path.join(root, "public", "options.html"), "utf8");
const css = readFileSync(path.join(root, "public", "style.css"), "utf8");

const html = `${popup}\n${options}`;
const checks = [
  ["both pages declare German language", (html.match(/<html[^>]*\blang="de"/g) ?? []).length >= 2],
  ["both pages contain viewport meta", (html.match(/<meta[^>]*name="viewport"/g) ?? []).length >= 2],
  ["main content is a polite live region", /aria-live="polite"/.test(popup)],
  ["toast uses role=status", /id="toast"[^>]*role="status"/.test(popup)],
  ["no inline script blocks", !/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)],
  ["no inline event handler attributes", !/\son[a-z]+\s*=/i.test(html)],
  ["visible focus indicator defined", css.includes(":focus-visible")],
  ["focus outline is not removed globally", !/outline\s*:\s*(none|0)\b/.test(css)],
  ["prefers-reduced-motion respected", css.includes("prefers-reduced-motion")],
  [
    "system prefers-color-scheme mapping defined",
    css.includes("prefers-color-scheme: dark") && css.includes('html[data-theme="system"]'),
  ],
  [
    "all explicit color schemes defined",
    ["light", "dark", "high-contrast"].every((theme) =>
      new RegExp(`html\\[data-theme="${theme}"\\]`).test(css),
    ),
  ],
  ["form controls are wrapped in labels or labelled", /aria-label=/.test(popup) && /<label>/.test(popup)],
  ["theme select has accessible name", /id="theme-select"[^>]*aria-label=/.test(popup)],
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
