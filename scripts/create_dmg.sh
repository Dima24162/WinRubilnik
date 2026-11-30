#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$DIR/build"
DMG_STAGING="$BUILD_DIR/dmg_staging"
DMG_OUTPUT="$BUILD_DIR/Rubilnik-macOS.dmg"

echo "💿 Creating DMG installer package..."

# Ensure app is built
bash "$DIR/scripts/build_app.sh"

rm -rf "$DMG_STAGING" "$DMG_OUTPUT"
mkdir -p "$DMG_STAGING"

# Copy App
cp -R "$BUILD_DIR/Rubilnik.app" "$DMG_STAGING/"

# Add Applications symlink
ln -s /Applications "$DMG_STAGING/Applications"

cp "$DIR/README.md" "$DMG_STAGING/README.md"
# Unsigned build: Gatekeeper blocks the first launch, so the way past it sits right next to the app.
cp "$DIR/scripts/dmg_open_help.txt" "$DMG_STAGING/Если не открывается.txt"

# Create DMG with hdiutil
hdiutil create -volname "Rubilnik" -srcfolder "$DMG_STAGING" -ov -format UDZO "$DMG_OUTPUT"
rm -rf "$DMG_STAGING"

echo "✅ DMG успешно собран: $DMG_OUTPUT"

