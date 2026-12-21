#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Embed the built Safeky Credential Provider Extension into Safeky.app and
# re-sign the extension and app. For distribution, set CODESIGN_IDENTITY to a
# Developer ID Application identity with matching provisioning profiles for
# App Group group.org.safeky.desktop and AutoFill Credential Provider.
#
# Usage:
#   scripts/embed-macos-credential-provider.sh /path/to/Safeky.app
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "embed-macos-credential-provider.sh must be run on macOS." >&2
  exit 1
fi
if [ "$#" -lt 1 ]; then
  echo "Usage: $0 /path/to/Safeky.app" >&2
  exit 1
fi

APP="$1"
if [ ! -d "$APP/Contents" ]; then
  echo "Not a macOS app bundle: $APP" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUTPUT_DIR="${TMPDIR:-/tmp}/safeky-credential-provider-build"
bash "$SCRIPT_DIR/build-macos-credential-provider.sh" "$OUTPUT_DIR"
APPEX="$OUTPUT_DIR/DerivedData/Build/Products/Release/SafekyCredentialProvider.appex"

PLUGINS="$APP/Contents/PlugIns"
mkdir -p "$PLUGINS"
rm -rf "$PLUGINS/SafekyCredentialProvider.appex"
cp -R "$APPEX" "$PLUGINS/SafekyCredentialProvider.appex"

IDENTITY="${CODESIGN_IDENTITY:--}"
ENTITLEMENTS="$SCRIPT_DIR/../macos/CredentialProvider/CredentialProvider.entitlements"
codesign --force --timestamp=none --options runtime \
  --entitlements "$ENTITLEMENTS" --sign "$IDENTITY" \
  "$PLUGINS/SafekyCredentialProvider.appex"
codesign --force --timestamp=none --options runtime --sign "$IDENTITY" "$APP"
echo "Embedded and signed SafekyCredentialProvider.appex in $APP"
