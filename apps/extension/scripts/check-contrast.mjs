// SPDX-License-Identifier: GPL-3.0-or-later
// WCAG 2.2 contrast check for the extension semantic color tokens.
// Usage: node scripts/check-contrast.mjs

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const cssPath = path.resolve(here, "..", "public", "style.css");
const css = readFileSync(cssPath, "utf8");

const palettes = {
  light: {
    bg: "#f4f6fb",
    surface: "#ffffff",
    "surface-2": "#eef1f7",
    text: "#172033",
    muted: "#5e6a82",
    accent: "#2457d6",
    "accent-text": "#ffffff",
    danger: "#b3261e",
    "danger-soft": "#fdeceb",
    ok: "#17663a",
    "ok-soft": "#e7f6ed",
    warn: "#7a4b00",
    "warn-soft": "#fff4d6",
    focus: "#2457d6",
  },
  dark: {
    bg: "#11151f",
    surface: "#181e2b",
    "surface-2": "#222a3b",
    text: "#e9eefb",
    muted: "#9aa8c2",
    accent: "#7aa2ff",
    "accent-text": "#0d1320",
    danger: "#ff8a80",
    "danger-soft": "#3a1d1b",
    ok: "#7ee2a8",
    "ok-soft": "#163323",
    warn: "#ffd479",
    "warn-soft": "#3a2f14",
    focus: "#a8c4ff",
  },
  "high-contrast": {
    bg: "#000000",
    surface: "#000000",
    "surface-2": "#1c1c1c",
    text: "#ffffff",
    muted: "#f0f0f0",
    accent: "#ffe066",
    "accent-text": "#000000",
    danger: "#ff9c9c",
    "danger-soft": "#3b0000",
    ok: "#8dffb0",
    "ok-soft": "#003018",
    warn: "#ffe066",
    "warn-soft": "#332a00",
    focus: "#8dffb0",
  },
};

const pairs = [
  ["text", "bg"],
  ["text", "surface"],
  ["muted", "surface"],
  ["accent-text", "accent"],
  ["text", "surface-2"],
  ["danger", "surface"],
  ["danger", "danger-soft"],
  ["ok", "ok-soft"],
  ["warn", "warn-soft"],
  ["focus", "surface"],
  ["focus", "bg"],
];

function luminance(hex) {
  const channels = hex
    .replace("#", "")
    .match(/.{2}/g)
    .map((part) => parseInt(part, 16) / 255)
    .map((value) =>
      value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4,
    );
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrast(a, b) {
  const la = luminance(a);
  const lb = luminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

let failed = 0;
for (const [name, palette] of Object.entries(palettes)) {
  for (const token of Object.keys(palette)) {
    if (!css.toLowerCase().includes(palette[token])) {
      console.error(`missing token color ${name}.${token}=${palette[token]} in style.css`);
      failed += 1;
    }
  }
  for (const [fg, bg] of pairs) {
    const ratio = contrast(palette[fg], palette[bg]);
    const ok = ratio >= 4.5;
    if (!ok) failed += 1;
    console.log(`${ok ? "ok  " : "FAIL"} ${name.padEnd(14)} ${fg}/${bg}: ${ratio.toFixed(2)}:1`);
  }
}
if (failed > 0) {
  console.error(`${failed} contrast/token check(s) failed`);
  process.exit(1);
}
console.log("All contrast pairs pass WCAG AA (4.5:1).");
