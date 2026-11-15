#!/usr/bin/env bash

echo "🧹 Удаление Rubilnik..."
echo "Будут сняты правила фаервола, остановлен и удалён демон, удалены приложение, утилита rubilnik, настройки и логи."
printf "Продолжить? [y/N] "
read -r answer
case "$answer" in
    y|Y|д|Д|yes|да) ;;
    *) echo "Отменено."; exit 0 ;;
esac
PLIST="/Library/LaunchDaemons/com.pleaseforbes.rubilnik.plist"

# Ask the daemon to step down cleanly first: it removes its rules, releases pf and thaws processes.
/usr/local/bin/rubilnik disable 2>/dev/null || true
/usr/local/bin/rubilnik resume 2>/dev/null || true

sudo launchctl bootout system "$PLIST" 2>/dev/null || sudo launchctl unload -w "$PLIST" 2>/dev/null || true
sudo pkill -x rubilnik-daemon 2>/dev/null || true
pkill -x RubilnikApp 2>/dev/null || true
sudo rm -f "$PLIST"

# Belt and braces: flush the anchor and release a leftover pf reference.
sudo /sbin/pfctl -a com.apple/pleaseforbes_rubilnik -F all 2>/dev/null || true
if [ -f /var/run/rubilnik.pftoken ]; then
    sudo /sbin/pfctl -X "$(sudo cat /var/run/rubilnik.pftoken)" 2>/dev/null || true
fi

sudo rm -rf "/Library/Application Support/Rubilnik"
sudo rm -f /usr/local/bin/rubilnik /opt/homebrew/bin/rubilnik
sudo rm -f /var/run/rubilnik.sock /var/run/rubilnik.frozen /var/run/rubilnik.pid /var/run/rubilnik.guard /var/run/rubilnik.pftoken
sudo rm -f /var/log/rubilnik-daemon.log /var/log/rubilnik-daemon.err
sudo rm -rf "/Applications/Rubilnik.app"

echo "✅ Rubilnik удалён, правила фаервола сняты."
