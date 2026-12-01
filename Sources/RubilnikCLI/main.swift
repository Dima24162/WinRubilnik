import Foundation
import RubilnikCore
import Darwin

// Colours only on a terminal: piped or redirected output stays free of escape codes.
let useColor = isatty(STDOUT_FILENO) != 0
let green = useColor ? "\u{001B}[32m" : "", red = useColor ? "\u{001B}[31m" : "", cyan = useColor ? "\u{001B}[36m" : ""
let yellow = useColor ? "\u{001B}[33m" : "", reset = useColor ? "\u{001B}[0m" : ""
let daemonHint = "Демон не отвечает. Установите его: bash scripts/install.sh (или «Установить Rubilnik.command» из DMG)."

func printBanner() {
    print("""
    \(green)
    🛡️  RUBILNIK — ANTI-LEAK KILLSWITCH
    ==============================================\(reset)
    """)
}

func printHelp() {
    printBanner()
    print("""
    Использование: rubilnik <команда>

    Команды:
      status              Статус защиты, интерфейс и процессы
      enable              Включить фаервол (до выключения или перезагрузки Mac)
      disable             Выключить защиту и снять правила
      pause [сек]         Снять фаервол на время (по умолчанию 900 с)
      unpause             Досрочно закончить паузу
      services            Показать, какие нейросети защищаются
      services <список>   Задать список, например: rubilnik services Claude,Cursor
      vpn [адрес|clear]   Показать, задать или убрать VPN-сервер в белом списке
      autofreeze [on|off] Замораживать ли процессы ИИ при обрыве туннеля
      freeze              Заморозить процессы выбранных ИИ (SIGSTOP)
      resume              Разморозить процессы (SIGCONT)
      test                Самопроверка, включая реальную попытку прямого соединения
      processes           Список обнаруженных ИИ-процессов
      reset-stats         Обнулить счётчик перехваченных обрывов VPN
    """)
}

func proxyHint(_ mode: TunnelMode, isVPN: Bool) -> String? {
    if mode == .systemProxy {
        return "VPN работает как System Proxy без utun: прямой трафик к ИИ блокируется, но авто-заморозка не сработает. Включите режим TUN в VPN-клиенте."
    }
    return isVPN ? nil : "Туннель не поднят: при включённой защите ИИ-сервисы недоступны, пока VPN не подключится."
}

/// Runs a command that needs the daemon and prints its reply. Exits non-zero on failure.
func runDaemonCommand(_ command: IPCCommand, icon: String = "✅") -> Never {
    guard let resp = RubilnikClient.send(command) else {
        print("❌ \(daemonHint)")
        exit(2)
    }
    print(resp.success ? "\(icon) \(resp.message)" : "❌ \(resp.message)")
    exit(resp.success ? 0 : 1)
}

let args = CommandLine.arguments
guard args.count > 1 else {
    printHelp()
    exit(0)
}

switch args[1].lowercased() {
case "status":
    printBanner()
    if RubilnikClient.isDaemonInstalled, !RubilnikClient.hasLiveState {
        // Reading the status must not start the daemon: with the guard off nothing runs at all.
        print("  Статус защиты:         \(red)○ ВЫКЛЮЧЕНА\(reset)")
        print("  Демон:                 не запущен (стартует только по команде rubilnik enable или из приложения)")
        exit(0)
    }
    if let state = RubilnikClient.send(.status)?.state {
        let shield: String
        if !state.isGuardActive {
            shield = "\(red)○ ВЫКЛЮЧЕНА\(reset)"
        } else if state.isPaused {
            shield = "\(yellow)◐ ПАУЗА (ещё \(state.pauseRemainingSeconds) с)\(reset)"
        } else if state.isFirewallLive {
            shield = "\(green)● АКТИВНА\(reset)"
        } else {
            shield = "\(red)✖ ВКЛЮЧЕНА, НО ФАЕРВОЛ НЕ РАБОТАЕТ\(reset)"
        }
        print("  Статус защиты:         \(shield)")
        print("  Маршрут к ИИ:          \(state.currentInterface) (режим: \(state.tunnelMode.rawValue))")
        print("  Правил в якоре pf:     \(state.pfRuleCount) (подключение: \(state.pfAttachMode.rawValue))")
        if let probe = state.leakProbePassed {
            print("  Зонд прямого трафика:  \(probe ? "\(green)отклонён ✓\(reset)" : "\(red)ПРОШЁЛ — утечка возможна\(reset)")")
        }
        print("  Нейросети:             \(state.enabledServices.joined(separator: ", "))")
        print("  Обрывов перехвачено:   \(state.preventedLeakCount)")
        print("  Авто-заморозка:        \(state.autoFreeze ? "включена" : "выключена")")
        print("  Заморожено PID:        \(state.frozenPIDs.count)\(state.isBreached ? "  \(red)(туннель сейчас упал)\(reset)" : "")")
        if let error = state.lastError { print("  \(red)Ошибка: \(error)\(reset)") }
        if state.isGuardActive, let hint = proxyHint(state.tunnelMode, isVPN: state.isVPN) { print("  \(yellow)ℹ️  \(hint)\(reset)") }
        print("\n  Обнаруженные процессы (\(state.protectedProcesses.count)):")
        for p in state.protectedProcesses {
            let mark = state.frozenPIDs.contains(p.pid) ? "\(cyan)❄️  ПАУЗА\(reset)" : "\(green)🟢 РАБОТАЕТ\(reset)"
            print("    - [PID \(p.pid)] \(p.name) · \(p.category) (\(mark))")
        }
    } else {
        print("  \(red)\(daemonHint)\(reset)")
        print("  Без демона защита не действует. Локальная проверка:")
        let route = NetworkGuard.shared.checkRoute()
        print("  Маршрут к ИИ:          \(route.interface) (режим: \(route.tunnelMode.rawValue))")
        print("  Обнаружено процессов:  \(ProcessManager.shared.scanProtectedProcesses().count)")
        exit(2)
    }

case "enable":
    runDaemonCommand(.enableGuard)

case "disable":
    runDaemonCommand(.disableGuard)

case "pause":
    var seconds = 900
    if args.count > 2 {
        guard let value = Int(args[2]), value > 0 else {
            print("❌ Укажите длительность паузы в секундах, например: rubilnik pause 900")
            exit(1)
        }
        seconds = value
    }
    runDaemonCommand(.pause(seconds: seconds), icon: "⏸️ ")

case "unpause":
    runDaemonCommand(.unpause, icon: "▶️ ")

case "services":
    if args.count > 2 {
        let wanted = args[2...].joined(separator: ",").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
        let keys = TargetDomains.allServiceKeys.filter { wanted.contains($0.lowercased()) }
        let unknown = wanted.filter { w in !TargetDomains.allServiceKeys.contains { $0.lowercased() == w } }
        guard unknown.isEmpty else {
            print("❌ Неизвестные сервисы: \(unknown.joined(separator: ", ")). Доступны: \(TargetDomains.allServiceKeys.joined(separator: ", "))")
            exit(1)
        }
        runDaemonCommand(.configure(services: keys, autoFreeze: nil, customVPNEndpoint: nil))
    }
    let enabled = RubilnikClient.send(.status)?.state?.enabledServices
    if enabled == nil { print("\(yellow)\(daemonHint)\(reset)") }
    for service in TargetDomains.services {
        let mark = enabled.map { $0.contains(service.key) ? "\(green)●\(reset)" : "○" } ?? "?"
        print("  \(mark) \(service.key.padding(toLength: 8, withPad: " ", startingAt: 0)) \(service.title)")
    }

case "vpn":
    if args.count > 2 {
        let raw = args[2...].joined(separator: " ")
        let endpoint = ["clear", "off", "none", "-"].contains(raw.lowercased()) ? "" : raw
        runDaemonCommand(.configure(services: nil, autoFreeze: nil, customVPNEndpoint: endpoint))
    } else {
        guard let state = RubilnikClient.send(.status)?.state else {
            print("❌ \(daemonHint)")
            exit(2)
        }
        if let host = state.customVPNEndpoint, !host.isEmpty {
            print("🔗 Пользовательский VPN-сервер: \(host)")
        } else {
            print("🔗 Пользовательский VPN-сервер не задан (используется автоопределение по маршрутам).")
            print("   Задать: rubilnik vpn <vless://… или IP:порт>     Убрать: rubilnik vpn clear")
        }
        print("   Адреса в белом списке: \(state.vpnEndpointIPs.isEmpty ? "нет" : state.vpnEndpointIPs.joined(separator: ", "))")
    }

case "autofreeze":
    if args.count > 2 {
        let value = args[2].lowercased()
        guard ["on", "off"].contains(value) else {
            print("❌ Укажите on или off")
            exit(1)
        }
        runDaemonCommand(.configure(services: nil, autoFreeze: value == "on", customVPNEndpoint: nil))
    }
    guard let state = RubilnikClient.send(.status)?.state else {
        print("❌ \(daemonHint)")
        exit(2)
    }
    print("Авто-заморозка при обрыве туннеля: \(state.autoFreeze ? "включена" : "выключена")")

case "freeze":
    // Freezing needs the daemon: it is the only one that remembers what to thaw later.
    runDaemonCommand(.freeze, icon: "❄️ ")

case "resume":
    if let resp = RubilnikClient.send(.resume) {
        print("▶️  \(resp.message)")
    } else {
        // Rescue path: no daemon, so thaw every target process that is currently stopped.
        let resumed = ProcessManager.shared.resumeAllStopped()
        print("▶️  Демон не отвечает. Разморожено напрямую: \(resumed.count) процессов")
    }

case "test":
    printBanner()
    print("🔬 САМОПРОВЕРКА")
    let targets = TargetDomains.resolveAllIPs()
    let rules = PFController.shared.generateRules(targetIPs: targets)
    let syntax = PFController.shared.validate(rules: rules)
    print("1. Правила: \(targets.count) адресов и подсетей по всем сервисам, синтаксис pf \(syntax.ok ? "корректен ✓" : "НЕ ПРОШЁЛ ❌")")
    print("2. Процессы: найдено \(ProcessManager.shared.scanProtectedProcesses().count)")
    guard let resp = RubilnikClient.send(.selfTest) else {
        print("3. \(red)\(daemonHint)\(reset)")
        print("\n❌ Итог: защита не действует (нет демона).")
        exit(2)
    }
    print("3. Демон:")
    for line in resp.message.components(separatedBy: "\n") { print("   \(line)") }
    // Independent check from this unprivileged process, so the verdict does not rest on the daemon alone.
    var ownProbeLeaked = false
    if resp.state?.isFirewallLive == true,
       let probeIP = TargetDomains.probeIPv4(services: Set(resp.state?.enabledServices ?? [])) {
        let probe = NetworkGuard.shared.leakProbe(probeIP: probeIP)
        ownProbeLeaked = !probe.leaking.isEmpty
        if ownProbeLeaked {
            print("4. \(red)Зонд из CLI: соединение с \(probeIP) через \(probe.leaking.joined(separator: ", ")) ПРОШЛО.\(reset)")
        } else if !probe.blocked.isEmpty {
            print("4. Зонд из CLI: соединение с \(probeIP) через \(probe.blocked.joined(separator: ", ")) отклонено ✓")
        } else {
            print("4. Зонд из CLI: выполнить не удалось, результат неизвестен.")
        }
    }
    // Is the service itself reachable through the VPN? Never asked without a tunnel.
    if let state = resp.state, state.isFirewallLive, NetworkGuard.shared.checkRoute().isVPN {
        let urls = [("Claude", "https://api.anthropic.com/"), ("Cursor", "https://api2.cursor.sh/"), ("ChatGPT", "https://api.openai.com/")]
        for (key, url) in urls where state.enabledServices.contains(key) {
            switch NetworkGuard.shared.httpStatus(url) {
            case nil: print("5. \(yellow)\(key): не отвечает через VPN. Если без защиты работает, добавьте адрес VPN-сервера: rubilnik vpn <ссылка>\(reset)")
            case 403?, 451?: print("5. \(yellow)\(key): отвечает, но отказывает в доступе. Возможно, сервису не подходит страна или адрес VPN; фаервол ни при чём.\(reset)")
            case let code?: print("5. \(key): доступен через VPN ✓ (HTTP \(code))")
            }
        }
    }
    let passed = resp.success && !ownProbeLeaked
    print(passed ? "\n\(green)✅ Итог: фаервол активен, прямой трафик к ИИ отклоняется.\(reset)" : "\n\(red)❌ Итог: защита сейчас НЕ действует.\(reset)")
    exit(passed ? 0 : 1)

case "reset-stats":
    runDaemonCommand(.resetStats, icon: "🔄")

case "processes":
    let procs = ProcessManager.shared.scanProtectedProcesses()
    print("Найдено целевых процессов (\(procs.count)):")
    for p in procs {
        print("  - PID \(p.pid), PPID \(p.ppid): \(p.name) [\(p.category)]")
    }

case "help", "-h", "--help":
    printHelp()

default:
    print("❌ Неизвестная команда: \(args[1]). Список команд: rubilnik help")
    exit(1)
}
