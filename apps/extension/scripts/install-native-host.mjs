// SPDX-License-Identifier: GPL-3.0-or-later
// Builds the Safeky native messaging host and registers it for Chrome,
// Chromium, Edge and Firefox for the current user.
//
// Usage: node scripts/install-native-host.mjs [--dry-run] [--no-build]
// Requires the Rust toolchain (builds crates/safeky-bridge --release).

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const repoRoot = path.resolve(extensionDir, "..", "..");
const HOST_NAME = "org.safeky.desktop.bridge";
const CHROME_EXTENSION_ID = "nfdodkannkkkbcpgnomhmaefioiplide";
const FIREFOX_EXTENSION_ID = "safeky@safeky.example";

const args = new Set(process.argv.slice(2));
const dryRun = args.has("--dry-run");
const noBuild = args.has("--no-build");

const isWindows = process.platform === "win32";
const isMac = process.platform === "darwin";
const hostBinary = path.join(
  repoRoot,
  "target",
  "release",
  isWindows ? "safeky-native-host.exe" : "safeky-native-host",
);

function run(command, commandArgs, options = {}) {
  const result = spawnSync(command, commandArgs, {
    stdio: options.stdio ?? "inherit",
    cwd: options.cwd ?? repoRoot,
    env: process.env,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} ${commandArgs.join(" ")} failed with exit code ${result.status}`);
  }
}

function chromeManifest() {
  return {
    name: HOST_NAME,
    description: "Safeky Desktop Bridge (authenticated local IPC)",
    path: hostBinary,
    type: "stdio",
    allowed_origins: [`chrome-extension://${CHROME_EXTENSION_ID}/`],
  };
}

function firefoxManifest() {
  return {
    name: HOST_NAME,
    description: "Safeky Desktop Bridge (authenticated local IPC)",
    path: hostBinary,
    type: "stdio",
    allowed_extensions: [FIREFOX_EXTENSION_ID],
  };
}

function writeJson(file, value) {
  console.log(`${dryRun ? "[dry-run] " : ""}write ${file}`);
  if (dryRun) {
    console.log(JSON.stringify(value, null, 2));
    return;
  }
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function registerWindows(key, manifestPath) {
  console.log(`${dryRun ? "[dry-run] " : ""}registry ${key} -> ${manifestPath}`);
  if (dryRun) return;
  run("reg", ["add", key, "/ve", "/t", "REG_SZ", "/d", manifestPath, "/f"]);
}

function installWindows() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  const hostDir = path.join(localAppData, "Safeky", "NativeMessagingHosts");
  const chromeFile = path.join(hostDir, `${HOST_NAME}.json`);
  const firefoxFile = path.join(hostDir, `${HOST_NAME}.firefox.json`);
  writeJson(chromeFile, chromeManifest());
  writeJson(firefoxFile, firefoxManifest());
  for (const subkey of ["Google\\Chrome", "Chromium", "Microsoft\\Edge"]) {
    registerWindows(
      `HKCU\\Software\\${subkey}\\NativeMessagingHosts\\${HOST_NAME}`,
      chromeFile,
    );
  }
  registerWindows(`HKCU\\Software\\Mozilla\\NativeMessagingHosts\\${HOST_NAME}`, firefoxFile);
}

function installUnix() {
  const home = os.homedir();
  const chromeDirs = isMac
    ? [
        path.join(home, "Library", "Application Support", "Google", "Chrome", "NativeMessagingHosts"),
        path.join(home, "Library", "Application Support", "Chromium", "NativeMessagingHosts"),
        path.join(home, "Library", "Application Support", "Microsoft Edge", "NativeMessagingHosts"),
      ]
    : [
        path.join(process.env.XDG_CONFIG_HOME || path.join(home, ".config"), "google-chrome", "NativeMessagingHosts"),
        path.join(process.env.XDG_CONFIG_HOME || path.join(home, ".config"), "chromium", "NativeMessagingHosts"),
        path.join(process.env.XDG_CONFIG_HOME || path.join(home, ".config"), "microsoft-edge", "NativeMessagingHosts"),
      ];
  for (const dir of chromeDirs) {
    writeJson(path.join(dir, `${HOST_NAME}.json`), chromeManifest());
  }
  const firefoxDir = isMac
    ? path.join(home, "Library", "Application Support", "Mozilla", "NativeMessagingHosts")
    : path.join(home, ".mozilla", "native-messaging-hosts");
  writeJson(path.join(firefoxDir, `${HOST_NAME}.json`), firefoxManifest());
}

function main() {
  if (!noBuild) {
    run("cargo", ["build", "-p", "safeky-bridge", "--release"]);
  }
  if (!existsSync(hostBinary) && !dryRun) {
    throw new Error(`native host binary missing: ${hostBinary}`);
  }
  console.log(`host: ${hostBinary}`);
  console.log(`chrome extension id: ${CHROME_EXTENSION_ID}`);
  console.log(`firefox extension id: ${FIREFOX_EXTENSION_ID}`);
  if (isWindows) installWindows();
  else installUnix();
  console.log("Native Messaging host installed. Restart the browser if it was running.");
}

try {
  main();
} catch (error) {
  console.error(String(error?.stack ?? error));
  process.exitCode = 1;
}
