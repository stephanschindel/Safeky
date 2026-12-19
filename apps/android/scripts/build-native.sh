#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-compiles libsafeky_ffi.so for Android ABIs using cargo-ndk.
# Requires: Rust Android targets, Android NDK, cargo-ndk, ANDROID_NDK_HOME or NDK_HOME.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
JNI_OUT="$(cd "$SCRIPT_DIR/.." && pwd)/app/src/main/jniLibs"
mkdir -p "$JNI_OUT"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "cargo-ndk not found. Install with: cargo install cargo-ndk" >&2
  exit 1
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -z "${NDK_HOME:-}" ]; then
  echo "ANDROID_NDK_HOME or NDK_HOME must point to an installed Android NDK." >&2
  exit 1
fi

cd "$REPO_ROOT"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$JNI_OUT" \
  build -p safeky-ffi --release --lib
echo "Android native libraries written to $JNI_OUT"
