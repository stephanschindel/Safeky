#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the macOS Credential Provider Extension (.appex) with XcodeGen and
# xcodebuild. Requires macOS 14+ SDK, Xcode and XcodeGen.
#
# Usage:
#   scripts/build-macos-credential-provider.sh [output_dir]
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-macos-credential-provider.sh must be run on macOS." >&2
  exit 1
fi
if ! command -v xcodegen >/dev/null 2>&1; then
  echo "xcodegen is required (e.g. brew install xcodegen)." >&2
  exit 1
fi
if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "xcodebuild is required (install Xcode)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROVIDER_DIR="$SCRIPT_DIR/../macos/CredentialProvider"
MACOS_DIR="$SCRIPT_DIR/../macos"
PROJECT_SPEC="$MACOS_DIR/project.yml"
OUTPUT_DIR="${1:-${TMPDIR:-/tmp}/safeky-credential-provider-build}"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
PROJECT_PATH="$MACOS_DIR/SafekyCredentialProvider.xcodeproj"
DERIVED_DATA="$OUTPUT_DIR/DerivedData"

xcodegen generate --spec "$PROJECT_SPEC" --project "$MACOS_DIR"
xcodebuild \
  -project "$PROJECT_PATH" \
  -scheme SafekyCredentialProvider \
  -configuration Release \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  build

APPEX="$DERIVED_DATA/Build/Products/Release/SafekyCredentialProvider.appex"
if [ ! -d "$APPEX" ]; then
  echo "Built extension not found: $APPEX" >&2
  exit 1
fi
echo "Built credential provider extension: $APPEX"
