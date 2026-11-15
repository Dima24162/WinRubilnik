#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

PLUGIN="/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
DEVELOPER_DIR_ACTUAL="$(xcode-select -p 2>/dev/null || true)"

# Standalone Apple Command Line Tools (without full Xcode.app) does not auto-load libTestingMacros.dylib.
if [ "$DEVELOPER_DIR_ACTUAL" = "/Library/Developer/CommandLineTools" ] && [ -f "$PLUGIN" ]; then
    exec swift test -Xswiftc -load-plugin-library -Xswiftc "$PLUGIN" "$@"
else
    exec swift test "$@"
fi

