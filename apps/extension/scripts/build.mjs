// SPDX-License-Identifier: GPL-3.0-or-later
// Builds the extension bundles for Chrome and Firefox:
//   1. wasm32 core + wasm-bindgen glue
//   2. TypeScript type check
//   3. esbuild bundles (background/popup/options ESM, content IIFE)
//   4. static assets + browser-specific manifest

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import { buildWasm } from "./build-wasm.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const distDir = path.join(extensionDir, "dist");
const generatedDir = path.join(extensionDir, "src", "generated", "safeky_wasm");

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    cwd: options.cwd ?? extensionDir,
    env: process.env,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed with exit code ${result.status}`);
  }
}

async function buildBrowser(browser, manifestName) {
  const outdir = path.join(distDir, browser);
  mkdirSync(outdir, { recursive: true });

  const common = {
    bundle: true,
    target: "es2022",
    platform: "browser",
    logLevel: "info",
    absWorkingDir: extensionDir,
  };
  await esbuild({
    ...common,
    entryPoints: [path.join(extensionDir, "src", "background.ts")],
    outfile: path.join(outdir, "background.js"),
    format: "esm",
  });
  await esbuild({
    ...common,
    entryPoints: [path.join(extensionDir, "src", "popup.ts")],
    outfile: path.join(outdir, "popup.js"),
    format: "esm",
  });
  await esbuild({
    ...common,
    entryPoints: [path.join(extensionDir, "src", "options.ts")],
    outfile: path.join(outdir, "options.js"),
    format: "esm",
  });
  await esbuild({
    ...common,
    entryPoints: [path.join(extensionDir, "src", "content.ts")],
    outfile: path.join(outdir, "content.js"),
    format: "iife",
  });

  cpSync(path.join(generatedDir, "safeky_wasm_bg.wasm"), path.join(outdir, "safeky_wasm_bg.wasm"));
  cpSync(path.join(extensionDir, "public"), outdir, { recursive: true });
  cpSync(path.join(extensionDir, "manifests", manifestName), path.join(outdir, "manifest.json"));
  console.log(`built extension for ${browser}: ${outdir}`);
}

async function main() {
  if (!existsSync(path.join(extensionDir, "node_modules", "typescript", "bin", "tsc"))) {
    throw new Error("dependencies missing: run `npm install` in apps/extension first");
  }
  buildWasm();
  run(process.execPath, [path.join(extensionDir, "node_modules", "typescript", "bin", "tsc"), "--noEmit"]);
  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });
  await buildBrowser("chrome", "manifest.chrome.json");
  await buildBrowser("firefox", "manifest.firefox.json");
}

main().catch((error) => {
  console.error(String(error?.stack ?? error));
  process.exitCode = 1;
});
