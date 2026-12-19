#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Generates the Kotlin UniFFI bindings for safeky-ffi into app/src/main/java.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR="$(cd "$SCRIPT_DIR/../app/src/main/java" && pwd)"

cd "$REPO_ROOT"
cargo build -p safeky-ffi --lib

case "$(uname -s)" in
  Darwin) HOST_LIB="target/debug/libsafeky_ffi.dylib" ;;
  MINGW*|MSYS*|CYGWIN*) HOST_LIB="target/debug/safeky_ffi.dll" ;;
  *) HOST_LIB="target/debug/libsafeky_ffi.so" ;;
esac

if [ ! -f "$HOST_LIB" ]; then
  echo "Host library not found: $HOST_LIB" >&2
  exit 1
fi

cargo run -p safeky-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$HOST_LIB" --language kotlin --out-dir "$OUT_DIR"
echo "Kotlin bindings generated in $OUT_DIR/uniffi/safeky_ffi"
