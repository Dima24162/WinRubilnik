#include "DaemonProtocol.hpp"
#include "NetworkGuard.hpp"
#include "ProcessManager.hpp"
#include "StringUtil.hpp"
#include "SystemInstaller.hpp"
#include "TargetDomains.hpp"
#include "WfpController.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace rubilnik;

namespace {

bool initConsoleColors() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    if (_isatty(_fileno(stdout)) == 0) return false;
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(hOut, &mode)) return false;
    SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    return true;
}

const bool gUseColor = initConsoleColors();
const std::string kGreen = gUseColor ? "\x1b[32m" : "";
const std::string kRed = gUseColor ? "\x1b[31m" : "";
const std::string kCyan = gUseColor ? "\x1b[36m" : "";
const std::string kYellow = gUseColor ? "\x1b[33m" : "";
const std::string kReset = gUseColor ? "\x1b[0m" : "";
const std::string kDaemonHint = "Служба не отвечает. Установите её через приложение («Установить службу защиты») или: winrubilnik-cli --install";

void printBanner() {
    std::cout << kGreen << "\n🛡️  WINRUBILNIK — ANTI-LEAK KILLSWITCH (Windows)\n==============================================" << kReset << "\n";
}

void printHelp() {
    printBanner();
    std::cout <<
R"(Использование: winrubilnik-cli <команда>

Команды:
  status              Статус защиты, интерфейс и процессы
  enable              Включить фаервол WFP (до выключения или перезагрузки ПК)
  disable             Выключить защиту и снять фильтры WFP
  pause [сек]         Снять фаервол на время (по умолчанию 900 с)
  unpause             Досрочно закончить паузу
  services            Показать, какие нейросети защищаются
  services <список>   Задать список, например: winrubilnik-cli services Claude,Cursor
  vpn [адрес|clear]   Показать, задать или убрать VPN-сервер в белом списке
  autofreeze [on|off] Замораживать ли процессы ИИ при обрыве туннеля
  freeze              Заморозить процессы выбранных ИИ (NtSuspendProcess)
  resume              Разморозить процессы (NtResumeProcess)
  test                Самопроверка, включая реальную попытку прямого соединения
  processes           Список обнаруженных ИИ-процессов
  reset-stats         Обнулить счётчик перехваченных обрывов VPN
  --install           Установить службу защиты Windows (требует прав администратора)
  --uninstall         Удалить службу, фильтры и файлы (требует прав администратора)
)";
}

std::optional<std::string> proxyHint(TunnelMode mode, bool isVPN) {
    if (mode == TunnelMode::SystemProxy) {
        return "VPN работает как System Proxy без TUN-адаптера: прямой трафик к ИИ блокируется, но авто-заморозка не сработает. Включите режим TUN в VPN-клиенте.";
    }
    if (!isVPN) {
        return "Туннель не поднят: при включённой защите ИИ-сервисы недоступны, пока VPN не подключится.";
    }
    return std::nullopt;
}

[[noreturn]] void runDaemonCommand(const IPCCommand& cmd, const std::string& icon = "✅") {
    auto resp = RubilnikClient::send(cmd);
    if (!resp) {
        std::cout << "❌ " << kDaemonHint << "\n";
        std::exit(2);
    }
    std::cout << (resp->success ? (icon + " " + resp->message) : ("❌ " + resp->message)) << "\n";
    std::exit(resp->success ? 0 : 1);
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
    std::vector<std::string> args;
    for (int i = 0; i < argc; ++i) args.push_back(toUtf8(argv[i]));

    if (args.size() <= 1) {
        printHelp();
        return 0;
    }

    std::string cmd = toLower(args[1]);

    if (cmd == "--install") {
        std::wstring exeDir = std::filesystem::path(argv[0]).parent_path().wstring();
        auto res = SystemInstaller::installFromDirectory(toUtf8(exeDir));
        std::cout << (res.status == InstallResult::Status::Succeeded ? "✅ " : "❌ ") << res.message << "\n";
        return res.status == InstallResult::Status::Succeeded ? 0 : 1;
    }

    if (cmd == "--uninstall") {
        auto res = SystemInstaller::uninstall(true);
        std::cout << (res.status == InstallResult::Status::Succeeded ? "✅ " : "❌ ") << res.message << "\n";
        return res.status == InstallResult::Status::Succeeded ? 0 : 1;
    }

    if (cmd == "status") {
        printBanner();
        if (RubilnikClient::isDaemonInstalled() && !RubilnikClient::hasLiveState()) {
            std::cout << "  Статус защиты:         " << kRed << "○ ВЫКЛЮЧЕНА" << kReset << "\n";
            std::cout << "  Служба:                не запущена (стартует только по команде winrubilnik-cli enable или из приложения)\n";
            return 0;
        }
        auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::Status));
        if (resp && resp->state) {
            const auto& state = *resp->state;
            std::string shield;
            if (!state.isGuardActive) {
                shield = kRed + "○ ВЫКЛЮЧЕНА" + kReset;
            } else if (state.isPaused) {
                shield = kYellow + "◐ ПАУЗА (ещё " + std::to_string(state.pauseRemainingSeconds) + " с)" + kReset;
            } else if (state.isFirewallLive()) {
                shield = kGreen + "● АКТИВНА" + kReset;
            } else {
                shield = kRed + "✖ ВКЛЮЧЕНА, НО ФАЕРВОЛ НЕ РАБОТАЕТ" + kReset;
            }
            std::cout << "  Статус защиты:         " << shield << "\n";
            std::cout << "  Маршрут к ИИ:          " << state.currentInterface << " (режим: " << tunnelModeToString(state.tunnelMode) << ")\n";
            std::cout << "  Фильтров WFP:          " << state.ruleCount << " (подключение: " << state.attachMode << ")\n";
            if (state.leakProbePassed) {
                std::cout << "  Зонд прямого трафика:  "
                          << (*state.leakProbePassed ? (kGreen + "отклонён ✓" + kReset) : (kRed + "ПРОШЁЛ — утечка возможна" + kReset))
                          << "\n";
            }
            std::cout << "  Нейросети:             " << join(state.enabledServices, ", ") << "\n";
            std::cout << "  Обрывов перехвачено:   " << state.preventedLeakCount << "\n";
            std::cout << "  Авто-заморозка:        " << (state.autoFreeze ? "включена" : "выключена") << "\n";
            std::cout << "  Заморожено PID:        " << state.frozenPIDs.size()
                      << (state.isBreached ? ("  " + kRed + "(туннель сейчас упал)" + kReset) : "") << "\n";
            if (state.lastError) std::cout << "  " << kRed << "Ошибка: " << *state.lastError << kReset << "\n";
            if (state.isGuardActive) {
                if (auto hint = proxyHint(state.tunnelMode, state.isVPN)) {
                    std::cout << "  " << kYellow << "ℹ️  " << *hint << kReset << "\n";
                }
            }
            std::cout << "\n  Обнаруженные процессы (" << state.protectedProcesses.size() << "):\n";
            for (const auto& p : state.protectedProcesses) {
                bool isFr = std::find(state.frozenPIDs.begin(), state.frozenPIDs.end(), p.pid) != state.frozenPIDs.end();
                std::string mark = isFr ? (kCyan + "❄️  ПАУЗА" + kReset) : (kGreen + "🟢 РАБОТАЕТ" + kReset);
                std::cout << "    - [PID " << p.pid << "] " << p.name << " · " << p.category << " (" << mark << ")\n";
            }
            return 0;
        } else {
            std::cout << "  " << kRed << kDaemonHint << kReset << "\n";
            std::cout << "  Без службы защита не действует. Локальная проверка:\n";
            auto route = NetworkGuard::shared().checkRoute();
            std::cout << "  Маршрут к ИИ:          " << route.interfaceName << " (режим: " << tunnelModeToString(route.tunnelMode) << ")\n";
            std::cout << "  Обнаружено процессов:  " << ProcessManager::shared().scanProtectedProcesses().size() << "\n";
            return 2;
        }
    }

    if (cmd == "enable") {
        IPCCommand c;
        c.kind = IPCCommand::Kind::EnableGuard;
        runDaemonCommand(c);
    }

    if (cmd == "disable") {
        IPCCommand c;
        c.kind = IPCCommand::Kind::DisableGuard;
        runDaemonCommand(c);
    }

    if (cmd == "pause") {
        int seconds = 900;
        if (args.size() > 2) {
            try {
                seconds = std::stoi(args[2]);
            } catch (...) {
                seconds = 0;
            }
            if (seconds <= 0) {
                std::cout << "❌ Укажите длительность паузы в секундах, например: winrubilnik-cli pause 900\n";
                return 1;
            }
        }
        IPCCommand c;
        c.kind = IPCCommand::Kind::Pause;
        c.pauseSeconds = seconds;
        runDaemonCommand(c, "⏸️ ");
    }

    if (cmd == "unpause") {
        IPCCommand c;
        c.kind = IPCCommand::Kind::Unpause;
        runDaemonCommand(c, "▶️ ");
    }

    if (cmd == "services") {
        if (args.size() > 2) {
            std::vector<std::string> joinedArgs(args.begin() + 2, args.end());
            auto rawItems = split(join(joinedArgs, ","), ',', true);
            std::vector<std::string> wanted;
            for (const auto& item : rawItems) {
                std::string t = toLower(trim(item));
                if (!t.empty()) wanted.push_back(t);
            }
            const auto& allKeys = TargetDomains::allServiceKeys();
            std::vector<std::string> keys;
            for (const auto& k : allKeys) {
                if (std::find(wanted.begin(), wanted.end(), toLower(k)) != wanted.end()) {
                    keys.push_back(k);
                }
            }
            std::vector<std::string> unknown;
            for (const auto& w : wanted) {
                bool found = false;
                for (const auto& k : allKeys) {
                    if (toLower(k) == w) { found = true; break; }
                }
                if (!found) unknown.push_back(w);
            }
            if (!unknown.empty()) {
                std::cout << "❌ Неизвестные сервисы: " << join(unknown, ", ")
                          << ". Доступны: " << join(allKeys, ", ") << "\n";
                return 1;
            }
            IPCCommand c;
            c.kind = IPCCommand::Kind::Configure;
            c.services = keys;
            runDaemonCommand(c);
        }

        auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::Status));
        if (!resp || !resp->state) {
            std::cout << kYellow << kDaemonHint << kReset << "\n";
        }
        for (const auto& s : TargetDomains::services()) {
            std::string mark = "?";
            if (resp && resp->state) {
                const auto& en = resp->state->enabledServices;
                bool on = std::find(en.begin(), en.end(), s.key) != en.end();
                mark = on ? (kGreen + "●" + kReset) : "○";
            }
            std::string padded = s.key;
            if (padded.size() < 8) padded.append(8 - padded.size(), ' ');
            std::cout << "  " << mark << " " << padded << " " << s.title << "\n";
        }
        return 0;
    }

    if (cmd == "vpn") {
        if (args.size() > 2) {
            std::vector<std::string> rest(args.begin() + 2, args.end());
            std::string raw = join(rest, " ");
            std::string lower = toLower(raw);
            std::string endpoint = (lower == "clear" || lower == "off" || lower == "none" || lower == "-") ? "" : raw;
            IPCCommand c;
            c.kind = IPCCommand::Kind::Configure;
            c.customVPNEndpoint = endpoint;
            runDaemonCommand(c);
        }
        auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::Status));
        if (!resp || !resp->state) {
            std::cout << "❌ " << kDaemonHint << "\n";
            return 2;
        }
        const auto& state = *resp->state;
        if (state.customVPNEndpoint && !state.customVPNEndpoint->empty()) {
            std::cout << "🔗 Пользовательский VPN-сервер: " << *state.customVPNEndpoint << "\n";
        } else {
            std::cout << "🔗 Пользовательский VPN-сервер не задан (используется автоопределение по маршрутам).\n";
            std::cout << "   Задать: winrubilnik-cli vpn <vless://… или IP:порт>     Убрать: winrubilnik-cli vpn clear\n";
        }
        std::cout << "   Адреса в белом списке: " << (state.vpnEndpointIPs.empty() ? "нет" : join(state.vpnEndpointIPs, ", ")) << "\n";
        return 0;
    }

    if (cmd == "autofreeze") {
        if (args.size() > 2) {
            std::string v = toLower(args[2]);
            if (v != "on" && v != "off") {
                std::cout << "❌ Укажите on или off\n";
                return 1;
            }
            IPCCommand c;
            c.kind = IPCCommand::Kind::Configure;
            c.autoFreeze = (v == "on");
            runDaemonCommand(c);
        }
        auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::Status));
        if (!resp || !resp->state) {
            std::cout << "❌ " << kDaemonHint << "\n";
            return 2;
        }
        std::cout << "Авто-заморозка при обрыве туннеля: " << (resp->state->autoFreeze ? "включена" : "выключена") << "\n";
        return 0;
    }

    if (cmd == "freeze") {
        IPCCommand c;
        c.kind = IPCCommand::Kind::Freeze;
        runDaemonCommand(c, "❄️ ");
    }

    if (cmd == "resume") {
        if (auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::Resume))) {
            std::cout << "▶️  " << resp->message << "\n";
        } else {
            auto resumed = ProcessManager::shared().resumeAllStopped();
            std::cout << "▶️  Служба не отвечает. Разморожено напрямую: " << resumed.size() << " процессов\n";
        }
        return 0;
    }

    if (cmd == "test") {
        printBanner();
        std::cout << "🔬 САМОПРОВЕРКА\n";
        auto targets = TargetDomains::resolveAllIPs();
        auto syntax = WfpController::shared().validate(targets);
        std::cout << "1. Правила: " << targets.size() << " адресов и подсетей по всем сервисам, валидация WFP "
                  << (syntax.first ? "пройдена ✓" : ("НЕ ПРОШЛА ❌ (" + syntax.second + ")")) << "\n";
        std::cout << "2. Процессы: найдено " << ProcessManager::shared().scanProtectedProcesses().size() << "\n";

        auto resp = RubilnikClient::send(IPCCommand(IPCCommand::Kind::SelfTest));
        if (!resp) {
            std::cout << "3. " << kRed << kDaemonHint << kReset << "\n";
            std::cout << "\n❌ Итог: защита не действует (нет службы).\n";
            return 2;
        }
        std::cout << "3. Служба:\n";
        for (const auto& line : split(resp->message, '\n', false)) {
            std::cout << "   " << line << "\n";
        }

        bool ownProbeLeaked = false;
        if (resp->state && resp->state->isFirewallLive()) {
            std::set<std::string> en(resp->state->enabledServices.begin(), resp->state->enabledServices.end());
            if (auto probeIP = TargetDomains::probeIPv4(en)) {
                auto probe = NetworkGuard::shared().leakProbe(*probeIP);
                ownProbeLeaked = !probe.leaking.empty();
                if (ownProbeLeaked) {
                    std::cout << "4. " << kRed << "Зонд из CLI: соединение с " << *probeIP << " через " << join(probe.leaking, ", ") << " ПРОШЛО." << kReset << "\n";
                } else if (!probe.blocked.empty()) {
                    std::cout << "4. Зонд из CLI: соединение с " << *probeIP << " через " << join(probe.blocked, ", ") << " отклонено ✓\n";
                } else {
                    std::cout << "4. Зонд из CLI: выполнить не удалось, результат неизвестен.\n";
                }
            }
        }

        if (resp->state && resp->state->isFirewallLive() && NetworkGuard::shared().checkRoute().isVPN) {
            const std::vector<std::pair<std::string, std::string>> urls = {
                {"Claude", "https://api.anthropic.com/"},
                {"Cursor", "https://api2.cursor.sh/"},
                {"ChatGPT", "https://api.openai.com/"}
            };
            const auto& en = resp->state->enabledServices;
            for (const auto& item : urls) {
                if (std::find(en.begin(), en.end(), item.first) == en.end()) continue;
                auto code = NetworkGuard::shared().httpStatus(item.second);
                if (!code) {
                    std::cout << "5. " << kYellow << item.first << ": не отвечает через VPN. Если без защиты работает, добавьте адрес VPN-сервера: winrubilnik-cli vpn <ссылка>" << kReset << "\n";
                } else if (*code == 403 || *code == 451) {
                    std::cout << "5. " << kYellow << item.first << ": отвечает, но отказывает в доступе. Возможно, сервису не подходит страна или адрес VPN; фаервол ни при чём." << kReset << "\n";
                } else {
                    std::cout << "5. " << item.first << ": доступен через VPN ✓ (HTTP " << *code << ")\n";
                }
            }
        }

        bool passed = resp->success && !ownProbeLeaked;
        std::cout << (passed
            ? ("\n" + kGreen + "✅ Итог: фаервол активен, прямой трафик к ИИ отклоняется." + kReset + "\n")
            : ("\n" + kRed + "❌ Итог: защита сейчас НЕ действует." + kReset + "\n"));
        return passed ? 0 : 1;
    }

    if (cmd == "reset-stats") {
        IPCCommand c;
        c.kind = IPCCommand::Kind::ResetStats;
        runDaemonCommand(c, "🔄");
    }

    if (cmd == "processes") {
        auto procs = ProcessManager::shared().scanProtectedProcesses();
        std::cout << "Найдено целевых процессов (" << procs.size() << "):\n";
        for (const auto& p : procs) {
            std::cout << "  - PID " << p.pid << ", PPID " << p.ppid << ": " << p.name << " [" << p.category << "]\n";
        }
        return 0;
    }

    if (cmd == "help" || cmd == "-h" || cmd == "--help") {
        printHelp();
        return 0;
    }

    std::cout << "❌ Неизвестная команда: " << args[1] << ". Список команд: winrubilnik-cli help\n";
    return 1;
}
