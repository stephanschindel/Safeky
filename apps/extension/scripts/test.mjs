// SPDX-License-Identifier: GPL-3.0-or-later
// Bundles TypeScript tests with esbuild and runs them via `node --test`.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const testsDir = path.join(extensionDir, "tests");
const outDir = path.join(extensionDir, "dist-tests");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const entries = readdirSync(testsDir)
  .filter((name) => name.endsWith(".test.ts"))
  .map((name) => path.join(testsDir, name));

if (entries.length === 0) {
  console.error("no test files found");
  process.exit(1);
}

await esbuild({
  entryPoints: entries,
  outdir: outDir,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  logLevel: "info",
});

const testFiles = readdirSync(outDir)
  .filter((name) => name.endsWith(".js"))
  .map((name) => path.join("dist-tests", name));
const result = spawnSync(process.execPath, ["--test", ...testFiles], {
  stdio: "inherit",
  cwd: extensionDir,
});
if ((result.status ?? 1) !== 0) process.exit(result.status ?? 1);

// Exercise the actual wasm32 build through wasm-bindgen in Node, if present.
const smokeScript = path.join(extensionDir, "scripts", "wasm-smoke.mjs");
if (existsSync(path.join(extensionDir, "src", "generated", "safeky_wasm", "safeky_wasm.js"))) {
  const smoke = spawnSync(process.execPath, [smokeScript], { stdio: "inherit", cwd: extensionDir });
  process.exit(smoke.status ?? 1);
}
process.exit(0);
