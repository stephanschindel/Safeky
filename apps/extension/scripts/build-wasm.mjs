// SPDX-License-Identifier: GPL-3.0-or-later
// Builds crates/safeky-wasm for wasm32-unknown-unknown and runs wasm-bindgen.
// Requires the Rust target `wasm32-unknown-unknown` and a matching
// `wasm-bindgen` CLI (0.2.130), available on PATH or via WASM_BINDGEN.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const repoRoot = path.resolve(extensionDir, "..", "..");
const generatedDir = path.join(extensionDir, "src", "generated", "safeky_wasm");
const wasmPath = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "safeky_wasm.wasm",
);

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    cwd: options.cwd ?? repoRoot,
    env: process.env,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed with exit code ${result.status}`);
  }
}

export function buildWasm() {
  run("cargo", ["build", "-p", "safeky-wasm", "--target", "wasm32-unknown-unknown", "--release"]);
  if (!existsSync(wasmPath)) {
    throw new Error(`missing wasm artifact: ${wasmPath}`);
  }
  const wasmBindgen = process.env.WASM_BINDGEN || "wasm-bindgen";
  rmSync(generatedDir, { recursive: true, force: true });
  mkdirSync(generatedDir, { recursive: true });
  run(wasmBindgen, [
    "--target",
    "web",
    "--out-dir",
    generatedDir,
    "--out-name",
    "safeky_wasm",
    wasmPath,
  ]);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    buildWasm();
  } catch (error) {
    console.error(String(error?.message ?? error));
    process.exitCode = 1;
  }
}
