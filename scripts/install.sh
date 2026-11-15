#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "🛡️  Rubilnik Installer"
echo "================================="

# Always rebuild so the installed daemon matches the sources.
bash "$DIR/scripts/build_app.sh"

APP_SOURCE="$DIR/build/Rubilnik.app"
source "$DIR/scripts/installer_body.sh"

echo "   Приложение: open '/Applications/Rubilnik.app'"
