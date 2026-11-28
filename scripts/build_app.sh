#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

echo "🔨 Building Rubilnik in Release mode..."
swift build -c release

APP_NAME="Rubilnik"
APP_DIR="$DIR/build/$APP_NAME.app"
CONTENTS="$APP_DIR/Contents"
MACOS="$CONTENTS/MacOS"
RESOURCES="$CONTENTS/Resources"

echo "📦 Creating $APP_NAME.app bundle..."
rm -rf "$APP_DIR"
mkdir -p "$MACOS" "$RESOURCES"

# Copy binaries
cp "$DIR/.build/release/RubilnikApp" "$MACOS/RubilnikApp"
cp "$DIR/.build/release/rubilnik-daemon" "$MACOS/rubilnik-daemon"
cp "$DIR/.build/release/rubilnik" "$MACOS/rubilnik"

# Copy AppIcon if present
if [ -f "$DIR/assets/AppIcon.icns" ]; then
    cp "$DIR/assets/AppIcon.icns" "$RESOURCES/AppIcon.icns"
fi

# Create Info.plist (regular app: Dock icon plus a menu bar item)
cat << 'EOF' > "$CONTENTS/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>RubilnikApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.pleaseforbes.rubilnik</string>
    <key>CFBundleName</key>
    <string>Rubilnik</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.1</string>
    <key>CFBundleVersion</key>
    <string>2</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

# Sign so the bundle has a valid, sealed signature (the linker's ad-hoc signature does not cover
# Info.plist or resources, and Apple Silicon refuses code whose signature does not verify).
# Set CODESIGN_IDENTITY="Developer ID Application: …" for a distributable build; default is ad-hoc.
IDENTITY="${CODESIGN_IDENTITY:--}"
SIGN_FLAGS=(--force --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then
    SIGN_FLAGS+=(--options runtime --timestamp)
fi
codesign "${SIGN_FLAGS[@]}" --identifier com.pleaseforbes.rubilnik.cli "$MACOS/rubilnik"
codesign "${SIGN_FLAGS[@]}" --identifier com.pleaseforbes.rubilnik.daemon "$MACOS/rubilnik-daemon"
codesign "${SIGN_FLAGS[@]}" "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "✅ App bundle created at: $APP_DIR (signature: $([ "$IDENTITY" = "-" ] && echo ad-hoc || echo "$IDENTITY"))"

