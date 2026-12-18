#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build a universal (arm64 + x86_64) Safeky Desktop app and DMG on macOS.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-macos.sh must be run on macOS." >&2
  exit 1
fi

rustup target add aarch64-apple-darwin x86_64-apple-darwin
npm ci
npm run build:mac
