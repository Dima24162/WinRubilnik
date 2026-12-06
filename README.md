# WinRubilnik

Windows-порт [Rubilnik](https://github.com/Vpnpomogi/Rubilnik) для Windows 10/11 (x64).

Kill switch для ИИ-сервисов: трафик к Claude, ChatGPT, Cursor, Gemini и другим выбранным сервисам разрешён **только через VPN-туннель**. Если туннель упал, фаервол ядра Windows (**Windows Filtering Platform**, WFP) отклоняет такие соединения на физических интерфейсах, а процессы ИИ-приложений можно автоматически поставить на паузу (`NtSuspendProcess`) до восстановления туннеля.

---

## Как это работает на Windows

1. **Фаервол ядра (WFP / Base Filtering Engine).** Служба `WinRubilnikService` открывает динамическую сессию WFP (`FWPM_SESSION_FLAG_DYNAMIC`) и загружает фильтры в собственный высокоприоритетный подслой (`ALE_AUTH_CONNECT_V4` / `V6`), не изменяя правила Брандмауэра Защитника Windows. Адреса ИИ-сервисов разрешены только через активные туннельные адаптеры (**Happ Xray TUN (`happ-xray`)**, **Happ TUN (`tun2proxy` / `sing-box`)**, WireGuard, Wintun, OpenVPN, TAP-Windows, AmneziaVPN, Tailscale, PPP/IKEv2 и др.); на остальных интерфейсах соединение мгновенно отклоняется.
   - Использование `FWPM_SESSION_FLAG_DYNAMIC` гарантирует, что при остановке службы или перезагрузке ПК все фильтры автоматически удаляются ядром.
2. **Проверка делом (`leakProbe`).** После загрузки фильтров служба пытается выполнить TCP-подключение к адресу ИИ-сервиса напрямую через каждый физический адаптер (`bind` на локальный IP адаптера + `IP_UNICAST_IF`). Защита считается включённой, только если эта попытка отклонена. То же делает `winrubilnik-cli test` (из службы и из CLI).
3. **Заморозка процессов (`NtSuspendProcess` / `NtResumeProcess`).** Когда маршрут к ИИ уходит с туннеля на физический интерфейс дольше 4 секунд (`TunnelWatch`), служба приостанавливает процессы выбранных ИИ-приложений и их потомков (кроме консольных программ, запущенных внутри пользовательского терминала: `cmd.exe`, `pwsh.exe`, `WindowsTerminal.exe`), а после восстановления туннеля — возобновляет их.

## Структура проекта

- [CMakeLists.txt](CMakeLists.txt) — сборка нативных C++20-модулей (через MSVC / `clang-cl` + Windows SDK)
- `src/RubilnikCore/` — основная библиотека:
  - `TargetDomains.*` — домены, CIDR Cloudflare/Copilot/Google/Anthropic, параллельный DNS-резолв, парсинг VPN-ссылок (`vless://`, `ss://`, `trojan://`, `vmess://`, `host:port`)
  - `WfpController.*` — управление фильтрами Windows Filtering Platform (`fwpuclnt.dll`)
  - `NetworkGuard.*` — проверка таблицы маршрутов (`GetBestRoute2`), детектор TUN-адаптеров (включая Happ Xray TUN / Happ TUN) и System Proxy, `leakProbe`, определение внешнего IP
  - `ProcessManager.*` — сканирование процессов (`CreateToolhelp32Snapshot`), заморозка/разморозка через `NtSuspendProcess` / `NtResumeProcess`
  - `TunnelWatch.*` — защита от ложных срабатываний при кратковременных переключениях маршрута (grace 4 с)
  - `DaemonProtocol.*` — IPC через Named Pipe (`\\.\pipe\PleaseForbesWinRubilnik`)
  - `SystemInstaller.*` — установка/удаление службы Windows `WinRubilnikService` (`SERVICE_DEMAND_START`)
- `src/RubilnikDaemon/` — системная служба `winrubilnik-daemon.exe` (также поддерживает `--console` для отладки)
- `src/RubilnikCLI/` — консольная утилита `winrubilnik-cli.exe`
- `src/RubilnikApp/` — графическое приложение и значок в системном трее `WinRubilnik.exe` на WPF (.NET Framework 4.8.1)
- `tests/RubilnikTests/` — юнит-тесты (`winrubilnik-tests.exe`)
- `scripts/` — PowerShell-скрипты сборки, тестирования, установки и удаления

## Сборка и тестирование

Требования: Windows 10/11 (x64), Visual Studio Build Tools (Windows SDK + MSBuild), CMake, опционально LLVM (`clang-cl`).

```powershell
# Сборка всех бинарников (build\WinRubilnik.exe, build\winrubilnik-daemon.exe, build\winrubilnik-cli.exe, build\winrubilnik-tests.exe)
powershell -ExecutionPolicy Bypass -File scripts\build.ps1

# Запуск юнит-тестов
powershell -ExecutionPolicy Bypass -File scripts\test.ps1
```

## Установка и запуск

1. Запустите `build\WinRubilnik.exe` и нажмите **«Установить службу защиты»** (потребуется подтверждение UAC), **или** выполните:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
   ```
   Установщик скопирует файлы в `C:\Program Files\WinRubilnik`, добавит папку в системный `PATH` и зарегистрирует службу `WinRubilnikService` с типом запуска *Вручную* (`SERVICE_DEMAND_START`): она стартует только при включении защиты или обращении CLI/GUI и сама завершается через 15 с после отключения защиты.
2. Включите защиту в окне приложения или командой `winrubilnik-cli enable`, затем проверьте: `winrubilnik-cli test`.

> Если ваш VPN-сервер работает за Cloudflare, добавьте ссылку на него (`vless://...` или `IP:порт`) в настройках WinRubilnik или командой `winrubilnik-cli vpn <ссылка>`.

## Команды CLI (`winrubilnik-cli.exe`)

```powershell
winrubilnik-cli status                # состояние защиты, маршрут, процессы
winrubilnik-cli enable                # включить фаервол WFP (до выключения или перезагрузки ПК)
winrubilnik-cli disable               # выключить и снять фильтры WFP
winrubilnik-cli test                  # самопроверка с реальной попыткой прямого соединения
winrubilnik-cli pause 900             # снять фаервол на 15 минут
winrubilnik-cli unpause
winrubilnik-cli services              # какие сервисы защищаются
winrubilnik-cli services Claude,Cursor
winrubilnik-cli vpn                   # VPN-сервер в белом списке
winrubilnik-cli vpn vless://…         # задать (сохранится только адрес хоста)
winrubilnik-cli vpn clear
winrubilnik-cli autofreeze            # замораживать ли процессы при обрыве туннеля
winrubilnik-cli autofreeze off        # или on
winrubilnik-cli freeze                # вручную заморозить процессы выбранных ИИ
winrubilnik-cli resume                # разморозить (работает и без службы)
winrubilnik-cli processes
winrubilnik-cli reset-stats           # обнулить счётчик перехваченных обрывов VPN
```

## Удаление

В приложении: **Настройки (⚙) → «Удалить WinRubilnik с Windows»**, либо через PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1
```

## Лицензия

[MIT](LICENSE)
