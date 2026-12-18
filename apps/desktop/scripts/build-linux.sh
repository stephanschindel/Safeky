#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build Safeky Desktop on Linux (Debian/Ubuntu dependencies must be installed).
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
  echo "Rust (1.91+) and Node.js (20+) are required." >&2
  exit 1
fi

if command -v pkg-config >/dev/null 2>&1; then
  for pkg in webkit2gtk-4.1 gtk+-3.0 librsvg-2.0; do
    if ! pkg-config --exists "$pkg"; then
      echo "Missing pkg-config package: $pkg" >&2
      echo "Install the Tauri Linux dependencies (see BUILDING.md)." >&2
      exit 1
    fi
  done
fi

npm ci
npm run build:linux
