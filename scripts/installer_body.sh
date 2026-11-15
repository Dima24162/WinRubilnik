# Shared install steps. Expects APP_SOURCE to point at a built "Rubilnik.app".
# Sourced by scripts/install.sh and embedded into the DMG's "Установить Rubilnik.command".

SUPPORT_DIR="/Library/Application Support/Rubilnik"
PLIST="/Library/LaunchDaemons/com.pleaseforbes.rubilnik.plist"

if [ ! -x "$APP_SOURCE/Contents/MacOS/rubilnik-daemon" ]; then
    echo "❌ Не найден rubilnik-daemon в: $APP_SOURCE"
    exit 1
fi

if [ "$(uname -m)" != "arm64" ]; then
    echo "❌ Эта сборка только для Mac на Apple Silicon (M1 и новее). Обнаружено: $(uname -m)"
    exit 1
fi
if [ "$(sw_vers -productVersion | cut -d. -f1)" -lt 13 ]; then
    echo "❌ Нужна macOS 13 или новее. Установлена: $(sw_vers -productVersion)"
    exit 1
fi

cat << 'ABOUT_EOF'
Что сделает установщик (нужен пароль администратора):
  • скопирует приложение в /Applications
  • скопирует демон в /Library/Application Support/Rubilnik (владелец root)
  • скопирует утилиту rubilnik в /usr/local/bin
  • зарегистрирует демон в /Library/LaunchDaemons/com.pleaseforbes.rubilnik.plist
    (работает от root, только он может управлять фаерволом pf; НЕ запускается при загрузке:
     стартует, когда вы включаете защиту, и завершается сам, когда она выключена)
  • снимет карантинную метку macOS со своих трёх установленных файлов
Фаервол после установки ВЫКЛЮЧЕН, пока вы сами его не включите.
Удаление: «Удалить Rubilnik.command» в образе или scripts/uninstall.sh.

ABOUT_EOF
printf "Продолжить? [y/N] "
read -r answer
case "$answer" in
    y|Y|д|Д|yes|да) ;;
    *) echo "Отменено, ничего не изменено."; exit 0 ;;
esac

echo "🔐 Установка демона (потребуется пароль администратора)..."
sudo -v

# Stop a previous version first; its SIGTERM handler removes its rules and thaws processes.
/usr/local/bin/rubilnik disable 2>/dev/null || true
/usr/local/bin/rubilnik resume 2>/dev/null || true
sudo launchctl bootout system "$PLIST" 2>/dev/null || sudo launchctl unload "$PLIST" 2>/dev/null || true
sudo pkill -x rubilnik-daemon 2>/dev/null || true
sleep 1
if [ -f /var/run/rubilnik.pftoken ]; then
    sudo /sbin/pfctl -X "$(sudo cat /var/run/rubilnik.pftoken)" 2>/dev/null || true
fi
sudo rm -f /var/run/rubilnik.sock /var/run/rubilnik.pid /var/run/rubilnik.guard /var/run/rubilnik.frozen /var/run/rubilnik.pftoken

sudo mkdir -p "$SUPPORT_DIR"
sudo cp "$APP_SOURCE/Contents/MacOS/rubilnik-daemon" "$SUPPORT_DIR/rubilnik-daemon"
sudo chown root:wheel "$SUPPORT_DIR" "$SUPPORT_DIR/rubilnik-daemon"
sudo chmod 755 "$SUPPORT_DIR" "$SUPPORT_DIR/rubilnik-daemon"

sudo mkdir -p /usr/local/bin
sudo cp "$APP_SOURCE/Contents/MacOS/rubilnik" /usr/local/bin/rubilnik
sudo chmod 755 /usr/local/bin/rubilnik

sudo tee "$PLIST" > /dev/null << 'PLIST_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.pleaseforbes.rubilnik</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/Application Support/Rubilnik/rubilnik-daemon</string>
    </array>
    <!-- No RunAtLoad: nothing starts at boot. launchd owns the socket and starts the daemon only
         when the app or the rubilnik command connects; the daemon exits by itself while the guard is off. -->
    <key>Sockets</key>
    <dict>
        <key>Listeners</key>
        <dict>
            <key>SockPathName</key>
            <string>/var/run/rubilnik.sock</string>
            <key>SockPathMode</key>
            <integer>438</integer>
        </dict>
    </dict>
    <!-- Restart only after a crash, so a guard that was on is not left without its daemon. -->
    <key>KeepAlive</key>
    <dict>
        <key>Crashed</key>
        <true/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardErrorPath</key>
    <string>/var/log/rubilnik-daemon.err</string>
    <key>StandardOutPath</key>
    <string>/var/log/rubilnik-daemon.log</string>
</dict>
</plist>
PLIST_EOF
sudo chown root:wheel "$PLIST"
sudo chmod 644 "$PLIST"

# Files copied out of a downloaded image keep the quarantine mark; macOS would then refuse to
# start the daemon in the background, where it cannot ask the user. Only our own copies are touched.
sudo xattr -d com.apple.quarantine "$SUPPORT_DIR/rubilnik-daemon" /usr/local/bin/rubilnik 2>/dev/null || true

sudo launchctl enable system/com.pleaseforbes.rubilnik 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST" 2>/dev/null || sudo launchctl load -w "$PLIST"

if [ "$APP_SOURCE" != "/Applications/Rubilnik.app" ]; then
    echo "📦 Копирование приложения в /Applications..."
    pkill -x RubilnikApp 2>/dev/null || true
    sudo rm -rf "/Applications/Rubilnik.app"
    sudo cp -R "$APP_SOURCE" /Applications/
    sudo chown -R "$(id -un)":staff "/Applications/Rubilnik.app"
    sudo xattr -dr com.apple.quarantine "/Applications/Rubilnik.app" 2>/dev/null || true
fi

# Wait for the daemon to answer before declaring success.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -S /var/run/rubilnik.sock ] && break
    sleep 0.5
done

echo ""
if [ -S /var/run/rubilnik.sock ]; then
    echo "✅ Установлено. Ничего не запущено: защита ВЫКЛЮЧЕНА, демон стартует только по вашей команде:"
    echo "     rubilnik enable     (или кнопка «Включить защиту» в приложении)"
    echo "   Затем проверьте:    rubilnik test"
else
    echo "❌ Демон не поднял сокет. Смотрите /var/log/rubilnik-daemon.log и /var/log/rubilnik-daemon.err"
    exit 1
fi
