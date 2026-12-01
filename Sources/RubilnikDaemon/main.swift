import Foundation
import RubilnikCore
import Darwin

/// Settings that survive daemon restarts and reboots.
struct DaemonConfig: Codable {
    var guardEnabled = false
    var services = TargetDomains.defaultEnabledServices
    var autoFreeze = true
    var preventedLeakCount = 0
    /// Host of the user's VPN server. Only the host is kept: a full link carries credentials.
    var customVPNEndpoint: String? = nil
    /// Last addresses that host resolved to, used when DNS is unavailable (e.g. while the tunnel is down).
    var customVPNIPs: [String]? = nil

    init() {}

    /// A key missing from an older config file keeps its default instead of discarding the whole file.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guardEnabled = try c.decodeIfPresent(Bool.self, forKey: .guardEnabled) ?? false
        services = try c.decodeIfPresent([String].self, forKey: .services) ?? TargetDomains.defaultEnabledServices
        autoFreeze = try c.decodeIfPresent(Bool.self, forKey: .autoFreeze) ?? true
        preventedLeakCount = try c.decodeIfPresent(Int.self, forKey: .preventedLeakCount) ?? 0
        customVPNEndpoint = try c.decodeIfPresent(String.self, forKey: .customVPNEndpoint)
        customVPNIPs = try c.decodeIfPresent([String].self, forKey: .customVPNIPs)
    }

    static func load() -> DaemonConfig {
        guard let data = FileManager.default.contents(atPath: RubilnikSocketConfig.configPath),
              var cfg = try? JSONDecoder().decode(DaemonConfig.self, from: data) else { return DaemonConfig() }
        // Earlier builds stored the whole link; reduce it to the host.
        if let stored = cfg.customVPNEndpoint {
            let host = TargetDomains.parseEndpointHost(from: stored)
            let safe = host.flatMap { TargetDomains.isProtectedAIHost($0) ? nil : $0 }
            if safe != stored {
                cfg.customVPNEndpoint = safe
                cfg.customVPNIPs = nil
                cfg.save()
            }
        }
        return cfg
    }

    func save() {
        try? FileManager.default.createDirectory(atPath: RubilnikSocketConfig.supportDirectory, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(self) {
            try? data.write(to: URL(fileURLWithPath: RubilnikSocketConfig.configPath), options: .atomic)
            chmod(RubilnikSocketConfig.configPath, 0o600)
        }
    }
}

private let logClock: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return formatter
}()
private let logLock = NSLock()

/// Every line carries a timestamp, so events can be matched against other apps' logs.
func log(_ message: String) {
    logLock.lock()
    defer { logLock.unlock() }
    print("\(logClock.string(from: Date())) [RubilnikDaemon] \(message)")
    fflush(stdout)
}

final class DaemonServer: @unchecked Sendable {
    private var state = RubilnikState()
    private var config = DaemonConfig.load()
    private let lock = NSLock()
    /// Serialises everything that talks to pfctl, so two commands can never interleave rule loads.
    private let pfQueue = DispatchQueue(label: "com.pleaseforbes.rubilnik.pf")
    private var serverFD: Int32 = -1
    private let socketPath = RubilnikSocketConfig.activeSocketPath
    private var tunnelWatch = TunnelWatch()
    private var pauseDeadline: Date?
    private var tick = 0
    private var signalSources: [DispatchSourceSignal] = []
    /// True when launchd handed us the listening socket (normal installed mode).
    private var socketFromLaunchd = false
    /// Last command that changed something; read-only polls do not count.
    private var lastActivity = Date()
    private var activeClients = 0
    /// With the guard off the daemon has nothing to do and exits after this long without commands.
    private static let idleExitSeconds: TimeInterval = 15

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    // MARK: Lifecycle

    func start() -> Never {
        guard geteuid() == 0 else {
            log("Нужны права root: pf и заморозка чужих процессов без них недоступны. Запустите через scripts/install.sh.")
            exit(1)
        }
        signal(SIGPIPE, SIG_IGN)
        adoptLaunchdSocket()
        // Started by hand (development): a second instance must not steal the socket from a healthy one.
        if !socketFromLaunchd, RubilnikClient.isDaemonAwake {
            log("Другой экземпляр демона уже работает. Выход.")
            exit(0)
        }
        log("Запуск (PID \(getpid()), \(socketFromLaunchd ? "по обращению через launchd" : "вручную"))")
        try? "\(getpid())".write(toFile: RubilnikSocketConfig.runningMarkerPath, atomically: true, encoding: .utf8)

        let thawed = ProcessManager.shared.adoptPersistence(at: RubilnikSocketConfig.frozenStatePath)
        if thawed > 0 { log("Разморожено \(thawed) процессов, оставшихся от прошлого запуска.") }

        // The guard comes back by itself only after a crash within the same boot (its marker is
        // still there and the rules are still in the kernel). After a reboot it stays off.
        let resumeGuard = FileManager.default.fileExists(atPath: RubilnikSocketConfig.guardMarkerPath)
        if config.guardEnabled != resumeGuard {
            config.guardEnabled = resumeGuard
            config.save()
        }

        locked {
            state.enabledServices = config.services
            state.autoFreeze = config.autoFreeze
            state.preventedLeakCount = config.preventedLeakCount
            state.isGuardActive = config.guardEnabled
            state.customVPNEndpoint = config.customVPNEndpoint
            state.vpnEndpointIPs = config.customVPNIPs ?? []
        }

        setupSignalHandlers()
        setupSocket()

        if config.guardEnabled {
            pfQueue.async { [self] in
                let result = applyGuard()
                log("Восстановление защиты после сбоя демона: \(result.message)")
            }
        }

        Thread.detachNewThread { [self] in monitorLoop() }
        Thread.detachNewThread { [self] in acceptLoop() }
        dispatchMain()
    }

    private func setupSignalHandlers() {
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            source.setEventHandler { [self] in
                log("Получен сигнал \(sig). Снимаю правила и размораживаю процессы.")
                pfQueue.sync { teardownFirewall() }
                ProcessManager.shared.resumeProcesses()
                cleanExit()
            }
            source.resume()
            signalSources.append(source)
        }
    }

    /// Takes the listening socket from launchd, which created it and starts us on the first connection.
    private func adoptLaunchdSocket() {
        // The API wants a non-optional pointer to overwrite, so it gets a placeholder to start with.
        let placeholder = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
        defer { placeholder.deallocate() }
        var fds = placeholder
        var count = 0
        guard launch_activate_socket("Listeners", &fds, &count) == 0, fds != placeholder else { return }
        defer { free(fds) }
        guard count > 0 else { return }
        serverFD = fds[0]
        for index in 1..<count { close(fds[index]) }
        socketFromLaunchd = true
    }

    /// Leaves without touching launchd's socket, so the next command can start us again.
    private func cleanExit() -> Never {
        unlink(RubilnikSocketConfig.runningMarkerPath)
        unlink(RubilnikSocketConfig.guardMarkerPath)
        if !socketFromLaunchd { unlink(socketPath) }
        exit(0)
    }

    private func setGuardMarker(_ on: Bool) {
        if on {
            FileManager.default.createFile(atPath: RubilnikSocketConfig.guardMarkerPath, contents: nil)
        } else {
            unlink(RubilnikSocketConfig.guardMarkerPath)
        }
    }

    private func setupSocket() {
        if socketFromLaunchd {
            log("IPC socket: \(socketPath) (от launchd)")
            return
        }
        unlink(socketPath)
        serverFD = RubilnikSocketConfig.open(path: socketPath, bindInstead: true)
        guard serverFD >= 0 else {
            log("Не удалось открыть сокет \(socketPath): errno \(errno)")
            exit(1)
        }
        // Anyone may connect (the app runs as the logged-in user); what they may *do* is decided per command.
        chmod(socketPath, 0o666)
        guard listen(serverFD, 16) == 0 else {
            log("listen() failed: errno \(errno)")
            exit(1)
        }
        log("IPC socket: \(socketPath)")
    }

    // MARK: Firewall

    /// Builds and loads the ruleset for the current settings, then proves it works. Runs on pfQueue.
    private func applyGuard() -> (ok: Bool, message: String) {
        let keys = Set(locked { config.services })
        let hostIPs = TargetDomains.resolveHostIPs(services: keys)
        let targets = TargetDomains.staticCIDRs(for: keys).union(hostIPs)
        var endpoints = NetworkGuard.shared.vpnEndpointHostRoutes()
        endpoints.formUnion(resolveCustomEndpoint())
        // Whatever the source, an address that an AI name resolves to is never allow-listed.
        endpoints = endpoints.filter(TargetDomains.isNumericIP).subtracting(hostIPs)
        locked { state.vpnEndpointIPs = endpoints.sorted() }
        let pf = PFController.shared

        do {
            try pf.loadAnchor(rules: pf.generateRules(targetIPs: targets, vpnEndpoints: endpoints))
        } catch {
            let message = error.localizedDescription
            locked {
                state.lastError = message
                state.pfRuleCount = 0
                state.pfAttachMode = .none
            }
            return (false, message)
        }

        // Loaded is not the same as evaluated: confirm the kernel really refuses direct traffic.
        let probeIP = TargetDomains.probeIPv4(among: hostIPs, services: keys)
        var probeRan = false
        func leaks() -> [String] {
            guard let probeIP else { return [] }
            let result = NetworkGuard.shared.leakProbe(probeIP: probeIP)
            probeRan = !result.blocked.isEmpty || !result.leaking.isEmpty
            return result.leaking
        }

        var mode: PFAttachMode = locked { state.pfAttachMode } == .mainRuleset ? .mainRuleset
            : (pf.mainRulesetReferencesAnchor() ? .wildcard : .none)
        var leaking = mode == .none ? ["?"] : leaks()
        if !leaking.isEmpty && mode != .mainRuleset {
            log("Якорь не вычисляется через com.apple/* (\(leaking.joined(separator: ","))). Подключаю явной строкой в основном наборе.")
            do {
                try pf.attachExplicitly()
                mode = .mainRuleset
                leaking = leaks()
            } catch {
                log("attachExplicitly: \(error.localizedDescription)")
                if mode == .none { leaking = ["?"] }
            }
        }

        let ruleCount = pf.checkAnchorRules().count
        let ok = leaking.isEmpty && ruleCount > 0
        let message = ok
            ? "Защита включена: \(targets.count) адресов и подсетей, \(ruleCount) правил, режим \(mode.rawValue)"
            : "Правила загружены, но прямой трафик к ИИ НЕ блокируется (\(leaking.joined(separator: ", ")))"
        locked {
            state.pfRuleCount = ruleCount
            state.pfAttachMode = mode
            state.leakProbePassed = probeRan ? leaking.isEmpty : nil
            state.lastError = ok ? nil : message
        }
        return (ok, message)
    }

    /// Addresses of the user's VPN server: freshly resolved, or the cached ones when DNS fails.
    private func resolveCustomEndpoint() -> Set<String> {
        guard let host = locked({ config.customVPNEndpoint }), !host.isEmpty else { return [] }
        let fresh = TargetDomains.resolveEndpointIPs(input: host).ips
        if fresh.isEmpty {
            return Set(locked { config.customVPNIPs ?? [] })
        }
        locked {
            if config.customVPNIPs.map(Set.init) != fresh {
                config.customVPNIPs = fresh.sorted()
                config.save()
            }
        }
        return fresh
    }

    /// Removes our rules and gives back the pf enable reference. Runs on pfQueue.
    private func teardownFirewall() {
        let pf = PFController.shared
        try? pf.flushAnchor()
        if locked({ state.pfAttachMode }) == .mainRuleset { pf.restoreMainRuleset() }
        pf.releasePF()
        locked {
            state.pfRuleCount = 0
            state.pfAttachMode = .none
            state.leakProbePassed = nil
        }
    }

    // MARK: Monitoring

    private func monitorLoop() {
        while true {
            // With the guard off there is nothing to watch: no route lookups, no process scans.
            let (working, idleFor, busy) = locked {
                (state.isGuardActive, Date().timeIntervalSince(lastActivity), activeClients > 0)
            }
            if working {
                // This thread never returns to a run loop, so it needs its own pool per iteration.
                autoreleasepool { monitorTick() }
            } else if socketFromLaunchd, !busy, idleFor > Self.idleExitSeconds {
                log("Защита выключена, команд нет \(Int(Self.idleExitSeconds)) с. Демон завершает работу.")
                ProcessManager.shared.resumeProcesses()
                cleanExit()
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    private func monitorTick() {
        tick += 1
        let route = NetworkGuard.shared.checkRoute()
        let services = Set(locked { config.services })

        // The process list is only for display; the breach path below always rescans.
        if tick % 4 == 1 {
            let procs = ProcessManager.shared.scanProtectedProcesses(categories: services)
            locked { state.protectedProcesses = procs }
        }

        enum Action { case none, freeze, resume, unpause }
        let action: Action = locked {
            state.currentInterface = route.interface
            state.isVPN = route.isVPN
            state.tunnelMode = route.tunnelMode
            state.frozenPIDs = ProcessManager.shared.frozenPIDs

            var result = Action.none
            if state.isPaused, let deadline = pauseDeadline {
                state.pauseRemainingSeconds = max(0, Int(deadline.timeIntervalSinceNow.rounded(.up)))
                if deadline <= Date() { result = .unpause }
            }

            // A failed lookup says nothing about the tunnel. Treating it as a drop would freeze
            // every protected app for no reason, so such a tick changes nothing.
            guard route.interface != "unknown" else { return result }

            let live = state.isGuardActive && !state.isPaused
            let event = tunnelWatch.update(isVPN: route.isVPN, live: live, breached: state.isBreached,
                                           now: ProcessInfo.processInfo.systemUptime)
            if event == .dropped {
                state.isBreached = true
                state.preventedLeakCount += 1
                state.lastBreachTime = Date()
                config.preventedLeakCount = state.preventedLeakCount
                config.save()
                result = config.autoFreeze ? .freeze : .none
                log("🚨 Туннель упал, маршрут ушёл на \(route.interface). Прямой трафик к ИИ закрыт фаерволом.")
            } else if event == .restored {
                state.isBreached = false
                result = .resume
                log("✅ Туннель восстановлен на \(route.interface).")
            }
            return result
        }

        switch action {
        case .freeze:
            let pids = ProcessManager.shared.scanProtectedProcesses(categories: services).map { $0.pid }
            let frozen = ProcessManager.shared.freezeProcesses(pids)
            // Disable, pause or resume may have run while we were scanning; do not leave anything stopped.
            if !locked({ state.isGuardActive && !state.isPaused && state.isBreached && config.autoFreeze }) {
                ProcessManager.shared.resumeProcesses()
            }
            locked { state.frozenPIDs = ProcessManager.shared.frozenPIDs }
            log("❄️ Заморожено процессов: \(frozen.count)")
        case .resume:
            let resumed = ProcessManager.shared.resumeProcesses()
            locked { state.frozenPIDs = [] }
            if !resumed.isEmpty { log("▶️ Разморожено процессов: \(resumed.count)") }
        case .unpause:
            endPause()
        case .none:
            break
        }

        let live = locked { state.isGuardActive && !state.isPaused }
        guard live else { return }

        // Every 10 s: if somebody flushed our anchor or disabled pf, put the rules back.
        if tick % 20 == 0 {
            pfQueue.async { [self] in
                guard locked({ state.isGuardActive && !state.isPaused }) else { return }
                let count = PFController.shared.checkAnchorRules().count
                if count == 0 || !PFController.shared.isPFEnabled() {
                    log("Правила исчезли из ядра или pf выключен. Загружаю заново.")
                    _ = applyGuard()
                } else {
                    locked { state.pfRuleCount = count }
                }
            }
        }
        // Every 60 s: CDN addresses rotate, so add whatever the names resolve to now.
        if tick % 120 == 0 {
            pfQueue.async { [self] in
                guard locked({ state.isGuardActive && !state.isPaused }) else { return }
                PFController.shared.addIPsToTable(TargetDomains.resolveHostIPs(services: Set(locked { config.services })))
            }
        }
    }

    private func endPause() {
        locked {
            state.isPaused = false
            state.pauseRemainingSeconds = 0
            pauseDeadline = nil
        }
        pfQueue.async { [self] in
            guard locked({ state.isGuardActive }) else { return }
            log("Пауза окончена: \(applyGuard().message)")
        }
    }

    // MARK: IPC

    private func acceptLoop() {
        while true {
            let clientFD = accept(serverFD, nil, nil)
            guard clientFD >= 0 else {
                if errno != EINTR { Thread.sleep(forTimeInterval: 0.05) }
                continue
            }
            // One slow or silent client must not block the others.
            DispatchQueue.global(qos: .userInitiated).async { [self] in autoreleasepool { handleClient(clientFD) } }
        }
    }

    private static func consoleUserID() -> uid_t? {
        var info = stat()
        guard stat("/dev/console", &info) == 0 else { return nil }
        return info.st_uid
    }

    private func handleClient(_ fd: Int32) {
        locked { activeClients += 1 }
        defer {
            close(fd)
            locked { activeClients -= 1 }
        }
        RubilnikSocketConfig.setTimeouts(fd, seconds: 5)

        // A request may arrive in several pieces; read until it parses, the client closes its side
        // or the size limit is reached.
        var request = Data()
        var parsed: IPCCommand?
        var buffer = [UInt8](repeating: 0, count: 8192)
        while parsed == nil, request.count < 65536 {
            let bytesRead = read(fd, &buffer, buffer.count)
            guard bytesRead > 0 else { break }
            request.append(contentsOf: buffer[0..<bytesRead])
            parsed = try? JSONDecoder().decode(IPCCommand.self, from: request)
        }
        guard !request.isEmpty else { return }

        guard let cmd = parsed else {
            sendResponse(IPCResponse(success: false, message: "Некорректная команда"), to: fd)
            return
        }

        var uid: uid_t = 0
        var gid: gid_t = 0
        let known = getpeereid(fd, &uid, &gid) == 0
        // Changing protection is reserved for root and the user sitting at this Mac.
        if !cmd.isReadOnly, !(known && (uid == 0 || uid == Self.consoleUserID())) {
            sendResponse(IPCResponse(success: false, message: "Недостаточно прав для этой команды"), to: fd)
            return
        }

        var peerPID: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &len)

        if !cmd.isReadOnly { locked { lastActivity = Date() } }
        // With the guard off nothing is polled in the background, so a status request looks things up itself.
        if cmd.isReadOnly, !locked({ state.isGuardActive }) { refreshIdleSnapshot() }
        sendResponse(processCommand(cmd, peerPID: peerPID > 1 ? peerPID : nil), to: fd)
        if !cmd.isReadOnly { locked { lastActivity = Date() } }
    }

    private func snapshot() -> RubilnikState { locked { state } }

    private func refreshIdleSnapshot() {
        let route = NetworkGuard.shared.checkRoute()
        let procs = ProcessManager.shared.scanProtectedProcesses(categories: Set(locked { config.services }))
        locked {
            state.currentInterface = route.interface
            state.isVPN = route.isVPN
            state.tunnelMode = route.tunnelMode
            state.protectedProcesses = procs
            state.frozenPIDs = ProcessManager.shared.frozenPIDs
        }
    }

    private func processCommand(_ cmd: IPCCommand, peerPID: pid_t?) -> IPCResponse {
        switch cmd {
        case .ping:
            return IPCResponse(success: true, message: "pong", state: snapshot())

        case .status:
            return IPCResponse(success: true, message: "OK", state: snapshot())

        case .enableGuard:
            locked {
                config.guardEnabled = true
                config.save()
                setGuardMarker(true)
                if !state.isGuardActive { tunnelWatch.reset() }
                state.isGuardActive = true
                state.isPaused = false
                state.pauseRemainingSeconds = 0
                pauseDeadline = nil
            }
            let result = pfQueue.sync { applyGuard() }
            log(result.message)
            // The monitor has not ticked yet after a cold start; without this the reply says "unknown".
            refreshIdleSnapshot()
            return IPCResponse(success: result.ok, message: result.message, state: snapshot())

        case .disableGuard:
            locked {
                config.guardEnabled = false
                config.save()
                setGuardMarker(false)
                state.isGuardActive = false
                state.isPaused = false
                state.isBreached = false
                state.pauseRemainingSeconds = 0
                state.lastError = nil
                pauseDeadline = nil
            }
            pfQueue.sync { teardownFirewall() }
            ProcessManager.shared.resumeProcesses()
            locked { state.frozenPIDs = [] }
            log("Защита выключена, правила сняты.")
            return IPCResponse(success: true, message: "Защита выключена", state: snapshot())

        case .pause(let seconds):
            guard locked({ state.isGuardActive }) else {
                return IPCResponse(success: false, message: "Защита не включена, ставить на паузу нечего", state: snapshot())
            }
            let duration = min(max(seconds, 10), 24 * 3600)
            locked {
                state.isPaused = true
                state.isBreached = false
                state.pauseRemainingSeconds = duration
                pauseDeadline = Date().addingTimeInterval(TimeInterval(duration))
            }
            pfQueue.sync { teardownFirewall() }
            ProcessManager.shared.resumeProcesses()
            locked { state.frozenPIDs = [] }
            log("Пауза на \(duration) с: правила сняты.")
            return IPCResponse(success: true, message: "Пауза на \(duration) с, фаервол снят", state: snapshot())

        case .unpause:
            guard locked({ state.isPaused }) else {
                return IPCResponse(success: true, message: "Пауза не активна", state: snapshot())
            }
            locked {
                state.isPaused = false
                state.pauseRemainingSeconds = 0
                pauseDeadline = nil
            }
            let result = pfQueue.sync { applyGuard() }
            return IPCResponse(success: result.ok, message: result.message, state: snapshot())

        case .freeze:
            let services = Set(locked { config.services })
            let pids = ProcessManager.shared.scanProtectedProcesses(categories: services, sparing: peerPID).map { $0.pid }
            let frozen = ProcessManager.shared.freezeProcesses(pids)
            locked { state.frozenPIDs = ProcessManager.shared.frozenPIDs }
            return IPCResponse(success: true, message: "Заморожено процессов: \(frozen.count)", state: snapshot())

        case .resume:
            let resumed = ProcessManager.shared.resumeProcesses()
            locked {
                state.frozenPIDs = []
                state.isBreached = false
            }
            return IPCResponse(success: true, message: "Разморожено процессов: \(resumed.count)", state: snapshot())

        case .configure(let services, let autoFreeze, let customVPNEndpoint):
            // The link is reduced to its host before anything is stored; a full link carries credentials.
            var parsedEndpoint: String?
            if let raw = customVPNEndpoint?.trimmingCharacters(in: .whitespacesAndNewlines) {
                if raw.isEmpty {
                    parsedEndpoint = ""
                } else if let host = TargetDomains.parseEndpointHost(from: raw) {
                    guard !TargetDomains.isProtectedAIHost(host) else {
                        return IPCResponse(success: false, message: "\(host) — адрес ИИ-сервиса, его нельзя добавить в белый список", state: snapshot())
                    }
                    parsedEndpoint = host
                } else {
                    return IPCResponse(success: false, message: "Не удалось распознать адрес VPN-сервера в этой строке", state: snapshot())
                }
            }
            var needsReload = false
            locked {
                if let services {
                    let valid = TargetDomains.allServiceKeys.filter { services.contains($0) }
                    if valid != config.services { needsReload = true }
                    config.services = valid
                    state.enabledServices = valid
                }
                if let autoFreeze {
                    config.autoFreeze = autoFreeze
                    state.autoFreeze = autoFreeze
                }
                if let newEndpoint = parsedEndpoint {
                    let value = newEndpoint.isEmpty ? nil : newEndpoint
                    if value != config.customVPNEndpoint {
                        needsReload = true
                        config.customVPNIPs = nil
                    }
                    config.customVPNEndpoint = value
                    state.customVPNEndpoint = value
                }
                config.save()
            }
            // Auto-freeze switched off during a drop: what it stopped must not stay stopped.
            if autoFreeze == false {
                ProcessManager.shared.resumeProcesses()
                locked { state.frozenPIDs = [] }
            }
            var message = "Настройки сохранены"
            var ok = true
            let procs = ProcessManager.shared.scanProtectedProcesses(categories: Set(locked { config.services }))
            locked { state.protectedProcesses = procs }
            if needsReload && locked({ state.isGuardActive && !state.isPaused }) {
                let result = pfQueue.sync { applyGuard() }
                ok = result.ok
                message = result.message
                if ok, let host = parsedEndpoint {
                    let ips = locked { state.vpnEndpointIPs }
                    if host.isEmpty {
                        message = "Пользовательский VPN-сервер удалён. " + message
                    } else if ips.isEmpty {
                        message = "Сервер \(host) сохранён, но его адрес пока не резолвится. " + message
                    } else {
                        message = "Сервер \(host) в белом списке. " + message
                    }
                }
            } else if parsedEndpoint != nil {
                // Guard is off: still resolve now, so the UI can show what will be allow-listed.
                let ips = resolveCustomEndpoint().sorted()
                locked { state.vpnEndpointIPs = ips }
                if let host = parsedEndpoint, !host.isEmpty {
                    message = ips.isEmpty ? "Сервер \(host) сохранён, но его адрес пока не резолвится" : "Сервер \(host) сохранён: \(ips.joined(separator: ", "))"
                } else {
                    message = "Пользовательский VPN-сервер удалён"
                }
            }
            return IPCResponse(success: ok, message: message, state: snapshot())

        case .resetStats:
            locked {
                config.preventedLeakCount = 0
                config.save()
                state.preventedLeakCount = 0
                state.lastBreachTime = nil
            }
            log("Счётчик обрывов VPN сброшен.")
            return IPCResponse(success: true, message: "Счётчик обрывов VPN сброшен", state: snapshot())

        case .selfTest:
            let result = runSelfTest()
            return IPCResponse(success: result.passed, message: result.detail, state: snapshot())
        }
    }

    private func runSelfTest() -> (passed: Bool, detail: String) {
        let route = NetworkGuard.shared.checkRoute()
        let current = snapshot()
        var lines = ["Маршрут к ИИ: \(route.interface) (режим: \(route.tunnelMode.rawValue))"]

        guard current.isGuardActive else {
            lines.append("⚠️ Защита выключена. Включите её: rubilnik enable")
            return (false, lines.joined(separator: "\n"))
        }
        guard !current.isPaused else {
            lines.append("⚠️ Защита на паузе ещё \(current.pauseRemainingSeconds) с, фаервол снят.")
            return (false, lines.joined(separator: "\n"))
        }

        let pf = PFController.shared
        let (ruleCount, enabled) = pfQueue.sync { (pf.checkAnchorRules().count, pf.isPFEnabled()) }
        lines.append("pf: \(enabled ? "включён" : "ВЫКЛЮЧЕН"), правил в якоре: \(ruleCount), подключение: \(current.pfAttachMode.rawValue)")

        var passed = enabled && ruleCount > 0 && current.pfAttachMode != .none
        // The real proof: try to reach an AI address straight through each physical interface.
        if let probeIP = TargetDomains.probeIPv4(services: Set(current.enabledServices)) {
            let probe = NetworkGuard.shared.leakProbe(probeIP: probeIP)
            if !probe.leaking.isEmpty {
                lines.append("❌ Зонд: прямое соединение с \(probeIP) через \(probe.leaking.joined(separator: ", ")) ПРОШЛО. Утечка возможна.")
                passed = false
            } else if !probe.blocked.isEmpty {
                lines.append("✓ Зонд: прямое соединение с \(probeIP) через \(probe.blocked.joined(separator: ", ")) отклонено.")
            } else if !probe.untested.isEmpty {
                lines.append("❌ Зонд: не удалось выполнить проверку через \(probe.untested.joined(separator: ", ")). Результат неизвестен.")
                passed = false
            } else {
                lines.append("Зонд: нет активных физических интерфейсов, проверять нечем.")
            }
            let ran = !probe.leaking.isEmpty || !probe.blocked.isEmpty
            locked { state.leakProbePassed = ran ? probe.leaking.isEmpty : nil }
        } else {
            lines.append("Зонд: не удалось получить адрес для проверки.")
        }

        if route.tunnelMode == .systemProxy {
            lines.append("ℹ️ VPN работает как System Proxy без utun. Прямой трафик к ИИ блокируется, но авто-заморозка не сработает: включите режим TUN в VPN-клиенте.")
        } else if !route.isVPN {
            lines.append("ℹ️ Туннель не поднят: ИИ-сервисы сейчас недоступны совсем, это штатное поведение.")
        }
        lines.append("Защищаемых процессов: \(current.protectedProcesses.count)")
        return (passed, lines.joined(separator: "\n"))
    }

    private func sendResponse(_ response: IPCResponse, to fd: Int32) {
        guard let data = try? JSONEncoder().encode(response) else { return }
        _ = RubilnikSocketConfig.writeAll(fd, data)
    }
}

DaemonServer().start()
