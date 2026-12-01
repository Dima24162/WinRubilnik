import AppKit
import SwiftUI
import UserNotifications
import RubilnikCore

/// Everything shown in the window comes from the root daemon; the app only displays it and sends commands.
@MainActor
final class RubilnikViewModel: ObservableObject {
    @Published var isGuardActive: Bool = false
    @Published var isPaused: Bool = false
    @Published var pauseRemaining: Int = 0
    @Published var currentInterface: String = "unknown"
    @Published var isVPN: Bool = false
    @Published var tunnelMode: TunnelMode = .none
    @Published var externalIP: String = "…"
    @Published var countryName: String = "определение…"
    @Published var preventedCount: Int = 0
    @Published var protectedProcesses: [ProcessInfoItem] = []
    @Published var frozenPIDs: [Int32] = []
    @Published var pfRuleCount: Int = 0
    /// Rules are loaded, attached and the last probe (if any) did not get through.
    @Published var firewallLive: Bool = false
    @Published var lastError: String? = nil
    @Published var daemonRunning: Bool = false
    @Published var isBreached: Bool = false
    @Published var currentScreen: AppScreen = .main
    @Published var customVPNEndpoint: String = ""
    @Published var customVPNHost: String = ""
    @Published var customVPNIPs: [String] = []
    @Published var vpnInputText: String = ""
    @Published var vpnNotice: String? = nil
    @Published var vpnNoticeIsError: Bool = false
    /// A command is on its way to the daemon; buttons are disabled and polls do not overwrite the optimistic UI.
    @Published var isApplying: Bool = false
    @Published var isInstalling: Bool = false
    @Published var confirmUninstall: Bool = false
    @Published var uninstallError: String? = nil

    @Published var enabledServices: [String: Bool] = Dictionary(
        uniqueKeysWithValues: TargetDomains.allServiceKeys.map { ($0, TargetDomains.defaultEnabledServices.contains($0)) }
    )

    // Self-test / command feedback
    @Published var isTesting: Bool = false
    @Published var testSuccess: Bool? = nil
    @Published var testFeedback: String? = nil

    @Published var autoFreezeProcesses: Bool = true
    @Published var soundAlerts: Bool = UserDefaults.standard.object(forKey: "soundAlerts") as? Bool ?? true {
        didSet { UserDefaults.standard.set(soundAlerts, forKey: "soundAlerts") }
    }

    /// The only request the app makes to a third party (ipapi.co, fallback api.ipify.org). Can be switched off.
    @Published var showExternalIP: Bool = UserDefaults.standard.object(forKey: "showExternalIP") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(showExternalIP, forKey: "showExternalIP")
            lastIPKey = ""
            refreshExternalIPIfNeeded()
        }
    }

    private var timer: Timer?
    private var isPolling = false
    private var hasState = false
    private var feedbackToken = 0
    private var noticeToken = 0
    private var lastIPKey = ""
    private var lastIPFetch = Date.distantPast
    private var lastIdleScan = Date.distantPast
    private var wasDaemonInstalled = RubilnikClient.isDaemonInstalled

    enum AppScreen {
        case main
        case settings
    }

    var tunnelHint: String? {
        guard isGuardActive, !isPaused, tunnelMode == .systemProxy else { return nil }
        return "VPN работает как System Proxy без utun: прямой трафик к ИИ блокируется, но авто-заморозка не сработает. Включите режим TUN в VPN-клиенте."
    }

    /// `preview` builds a model that never touches the daemon, the network or timers;
    /// it is used only to render documentation screenshots (`--snapshots`).
    init(preview: Bool = false) {
        guard !preview else { return }
        requestNotificationPermission()
        refreshState(force: true)
        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshState()
            }
        }
    }

    // MARK: Daemon I/O — every blocking call happens off the main thread

    /// The daemon runs only while the guard is on (or for a few seconds after a command).
    /// Connecting to it would make launchd start it, so the app connects only when something is
    /// already running — plus once at launch, to load the saved settings.
    func refreshState(force: Bool = false) {
        guard !isPolling else { return }
        let installed = RubilnikClient.isDaemonInstalled
        let justInstalled = installed && !wasDaemonInstalled
        wasDaemonInstalled = installed
        guard force || justInstalled || RubilnikClient.hasLiveState else {
            showIdle(installed: installed)
            return
        }
        isPolling = true
        Task.detached(priority: .utility) { [weak self] in
            let state = RubilnikClient.send(.status, timeout: 2)?.state
            await self?.finishPoll(state, fallbackRoute: nil)
        }
    }

    /// Guard off, no daemon process: keep local route/process status fresh without waking launchd.
    private func showIdle(installed: Bool) {
        daemonRunning = installed
        isGuardActive = false
        isPaused = false
        isBreached = false
        pfRuleCount = 0
        firewallLive = false
        frozenPIDs = []
        lastError = nil

        guard Date().timeIntervalSince(lastIdleScan) >= 2.0 else { return }
        lastIdleScan = Date()
        let selectedKeys = Set(TargetDomains.allServiceKeys.filter {
            enabledServices[$0] ?? TargetDomains.defaultEnabledServices.contains($0)
        })
        isPolling = true
        Task.detached(priority: .utility) { [weak self] in
            let route = NetworkGuard.shared.checkRoute()
            let procs = ProcessManager.shared.scanProtectedProcesses(categories: selectedKeys)
            await self?.finishLocalIdleRefresh(route: route, processes: procs)
        }
    }

    private func finishLocalIdleRefresh(route: RouteStatus, processes: [ProcessInfoItem]) {
        isPolling = false
        guard !isApplying else { return }
        currentInterface = route.interface
        isVPN = route.isVPN
        tunnelMode = route.tunnelMode
        protectedProcesses = processes
        refreshExternalIPIfNeeded()
    }

    private func finishPoll(_ state: RubilnikState?, fallbackRoute: RouteStatus?) {
        isPolling = false
        if let state {
            if !isApplying { apply(state) }
        } else {
            daemonRunning = false
            firewallLive = false
            pfRuleCount = 0
            isGuardActive = false
            if let route = fallbackRoute {
                currentInterface = route.interface
                isVPN = route.isVPN
                tunnelMode = route.tunnelMode
            }
        }
        refreshExternalIPIfNeeded()
    }

    private func apply(_ state: RubilnikState) {
        let wasBreached = isBreached
        daemonRunning = true
        isGuardActive = state.isGuardActive
        isPaused = state.isPaused
        pauseRemaining = state.pauseRemainingSeconds
        currentInterface = state.currentInterface
        isVPN = state.isVPN
        tunnelMode = state.tunnelMode
        isBreached = state.isBreached
        frozenPIDs = state.frozenPIDs
        preventedCount = state.preventedLeakCount
        pfRuleCount = state.pfRuleCount
        firewallLive = state.isFirewallLive && state.leakProbePassed != false
        lastError = state.lastError
        autoFreezeProcesses = state.autoFreeze
        protectedProcesses = state.protectedProcesses
        for key in TargetDomains.allServiceKeys {
            enabledServices[key] = state.enabledServices.contains(key)
        }
        customVPNHost = state.customVPNEndpoint ?? ""
        customVPNEndpoint = customVPNHost
        customVPNIPs = state.vpnEndpointIPs

        if hasState {
            if state.isBreached && !wasBreached {
                notify(title: "⚠️ Rubilnik: VPN упал", body: "Прямой трафик к ИИ закрыт фаерволом. Заморожено процессов: \(state.frozenPIDs.count).")
            } else if !state.isBreached && wasBreached && state.isVPN {
                notify(title: "✅ Rubilnik: туннель восстановлен", body: "Процессы продолжают работу.")
            }
        }
        hasState = true
    }

    /// Sends a command, then shows the daemon's answer. `quiet` hides the message when it succeeded.
    private func send(_ command: IPCCommand, quiet: Bool = false, timeout: Int = 30, done: (@MainActor (IPCResponse?) -> Void)? = nil) {
        isApplying = true
        Task.detached(priority: .userInitiated) { [weak self] in
            let response = RubilnikClient.send(command, timeout: timeout)
            await self?.finishCommand(response, quiet: quiet, done: done)
        }
    }

    private func finishCommand(_ response: IPCResponse?, quiet: Bool, done: (@MainActor (IPCResponse?) -> Void)?) {
        isApplying = false
        if let state = response?.state { apply(state) }
        if let done {
            done(response)
        } else if let response {
            if !response.success || !quiet { showFeedback(response.message, success: response.success) }
        } else {
            daemonRunning = false
            showFeedback("Демон не отвечает", success: false)
        }
    }

    private func showFeedback(_ text: String, success: Bool, seconds: UInt64 = 6) {
        feedbackToken += 1
        let token = feedbackToken
        testSuccess = success
        testFeedback = text
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard let self, self.feedbackToken == token else { return }
            self.testFeedback = nil
            self.testSuccess = nil
        }
    }

    // MARK: Actions

    func toggleGuard() {
        send(isGuardActive ? .disableGuard : .enableGuard)
    }

    func togglePause15() {
        send(isPaused ? .unpause : .pause(seconds: 900))
    }

    func toggleService(_ key: String) {
        let current = enabledServices[key] ?? TargetDomains.defaultEnabledServices.contains(key)
        enabledServices[key] = !current
        let activeKeys = TargetDomains.allServiceKeys.filter {
            enabledServices[$0] ?? TargetDomains.defaultEnabledServices.contains($0)
        }
        send(.configure(services: activeKeys, autoFreeze: nil, customVPNEndpoint: nil), quiet: true)
    }

    func setAutoFreeze(_ on: Bool) {
        autoFreezeProcesses = on
        send(.configure(services: nil, autoFreeze: on, customVPNEndpoint: nil), quiet: true)
    }

    func saveCustomVPN(_ endpoint: String) {
        send(.configure(services: nil, autoFreeze: nil, customVPNEndpoint: endpoint)) { [weak self] response in
            guard let self else { return }
            let ok = response?.success == true
            self.vpnNoticeIsError = !ok
            self.vpnNotice = response.map { ok ? "✓ \($0.message)" : $0.message } ?? "Демон не отвечает"
            if ok { self.vpnInputText = self.customVPNHost }
            self.noticeToken += 1
            let token = self.noticeToken
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 6_000_000_000)
                guard let self, self.noticeToken == token else { return }
                self.vpnNotice = nil
            }
        }
    }

    /// Asks first: the counter cannot be brought back once zeroed.
    func confirmResetStats() {
        let alert = NSAlert()
        alert.messageText = "Обнулить счётчик обрывов VPN?"
        alert.informativeText = "Сейчас перехвачено обрывов: \(preventedCount). Вернуть прежнее значение будет нельзя."
        alert.addButton(withTitle: "Обнулить")
        alert.addButton(withTitle: "Отмена")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        preventedCount = 0
        send(.resetStats)
    }

    func resumeBreach() {
        send(.resume)
    }

    func runSelfTest() {
        guard !isTesting else { return }
        isTesting = true
        testSuccess = nil
        testFeedback = "Проверка правил в ядре и зонд прямого соединения…"
        send(.selfTest, timeout: 20) { [weak self] response in
            guard let self else { return }
            self.isTesting = false
            guard let response else {
                self.showFeedback("Демон не установлен или не отвечает. Нажмите «Установить службу защиты» на главном экране.", success: false)
                return
            }
            // Show the verdict line, not the first lines of the report.
            let lines = response.message.components(separatedBy: "\n")
            let verdict = lines.first { $0.contains("❌") || $0.contains("⚠️") }
                ?? lines.first { $0.contains("Зонд") }
                ?? lines.first ?? ""
            let cleaned = ["✓ ", "❌ ", "⚠️ "].reduce(verdict) { $0.replacingOccurrences(of: $1, with: "") }
            self.showFeedback(cleaned, success: response.success, seconds: 10)
        }
    }

    func installSystemService() {
        guard !isInstalling, !isApplying else { return }
        isInstalling = true
        Task.detached(priority: .userInitiated) {
            let result = SystemInstaller.installFromCurrentBundle()
            await self.finishInstall(result)
        }
    }

    private func finishInstall(_ result: PrivilegedInstallResult) {
        isInstalling = false
        switch result {
        case .succeeded(let copiedToApplications):
            wasDaemonInstalled = true
            daemonRunning = true
            refreshState(force: true)
            let msg = copiedToApplications
                ? "Служба защиты установлена и Rubilnik скопирован в «Программы»."
                : "Служба защиты установлена и готова к работе."
            showFeedback(msg, success: true, seconds: 8)
        case .cancelled:
            showFeedback("Установка отменена пользователем.", success: false, seconds: 5)
        case .failed(let message):
            showFeedback("Ошибка установки: \(message)", success: false, seconds: 10)
        }
    }

    func uninstallSystemService() {
        guard !isInstalling, !isApplying else { return }
        isInstalling = true
        uninstallError = nil
        Task.detached(priority: .userInitiated) {
            let result = SystemInstaller.uninstall(removeAppBundle: true)
            await self.finishUninstall(result)
        }
    }

    private func finishUninstall(_ result: PrivilegedInstallResult) {
        isInstalling = false
        switch result {
        case .succeeded:
            daemonRunning = false
            isGuardActive = false
            NSApp.terminate(nil)
        case .cancelled:
            uninstallError = "Удаление отменено."
        case .failed(let message):
            uninstallError = "Ошибка удаления: \(message)"
        }
    }

    // MARK: External IP — looked up only when the route changes, and only if the user left it enabled

    private func refreshExternalIPIfNeeded() {
        guard showExternalIP else {
            externalIP = "IP скрыт"
            countryName = "проверка IP отключена"
            return
        }
        let key = "\(currentInterface)|\(isVPN)|\(isBreached)"
        guard key != lastIPKey, Date().timeIntervalSince(lastIPFetch) > 3 else { return }
        lastIPKey = key
        lastIPFetch = Date()
        Task { [weak self] in
            let info = await NetworkGuard.shared.fetchPublicIP()
            guard let self else { return }
            self.externalIP = info?.ip ?? "IP не определён"
            let name = info?.countryName ?? info?.countryCode ?? ""
            self.countryName = name.isEmpty ? "страна не определена" : "\(info?.flagEmoji ?? "") \(name)"
        }
    }

    // MARK: Notifications

    private var canNotify: Bool { Bundle.main.bundleIdentifier != nil }

    private func requestNotificationPermission() {
        guard canNotify else { return }
        Self.requestNotificationAuthorization()
    }

    /// UserNotifications runs its completion handler on its own background queue. A closure written
    /// inside this @MainActor class inherits main-actor isolation, and the Swift 6 runtime traps when
    /// such a closure runs off the main thread: the app crashed at every launch once notifications
    /// had been allowed. Closures formed in a nonisolated function carry no actor isolation.
    private nonisolated static func requestNotificationAuthorization() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func notify(title: String, body: String) {
        guard canNotify else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if soundAlerts { content.sound = .default }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    func formatSeconds(_ sec: Int) -> String {
        let m = sec / 60
        let s = sec % 60
        return String(format: "%02d:%02d", m, s)
    }
}

struct PopoverContentView: View {
    @ObservedObject var vm: RubilnikViewModel

    var body: some View {
        ZStack {
            Color(red: 0.11, green: 0.11, blue: 0.12).ignoresSafeArea()

            if vm.currentScreen == .settings {
                SettingsView(vm: vm)
            } else {
                MainGuardView(vm: vm)
            }
        }
        .frame(width: 340, height: 572)
        .foregroundColor(Color(red: 0.96, green: 0.96, blue: 0.97))
    }
}

// MARK: - Main Screen
struct MainGuardView: View {
    @ObservedObject var vm: RubilnikViewModel

    var body: some View {
        VStack(spacing: 0) {
            // Top Nav
            HStack {
                HStack(spacing: 7) {
                    Image(systemName: "shield.fill")
                        .font(.system(size: 14))
                        .foregroundColor(topStatusColor)
                    Text("Rubilnik")
                        .font(.system(size: 13, weight: .semibold))
                    Text("PleaseForbes")
                        .font(.system(size: 11, weight: .regular))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                }
                Spacer()
                Button(action: { vm.currentScreen = .settings }) {
                    Image(systemName: "gearshape")
                        .font(.system(size: 14))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        .padding(6)
                }
                .buttonStyle(.plain)
            }
            .frame(height: 38)
            .padding(.horizontal, 14)
            .overlay(Divider().background(Color.white.opacity(0.08)), alignment: .bottom)

            // Hero State Card
            VStack(spacing: 4) {
                if !vm.daemonRunning {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.system(size: 28))
                        .foregroundColor(.yellow)
                        .padding(.top, 6)
                    Text("Служба не установлена")
                        .font(.system(size: 14, weight: .semibold))
                    Text("Нажмите кнопку ниже для установки (Touch ID или пароль)")
                        .font(.system(size: 11))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 12)
                } else if vm.isBreached {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.system(size: 28))
                        .foregroundColor(Color(red: 1.0, green: 0.27, blue: 0.23))
                        .padding(.top, 6)
                    Text("Утечка пресечена!")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(Color(red: 1.0, green: 0.35, blue: 0.32))
                    Text("VPN упал • трафик к ИИ закрыт • заморожено: \(vm.frozenPIDs.count)")
                        .font(.system(size: 11))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                } else if vm.isPaused {
                    Image(systemName: "pause.circle.fill")
                        .font(.system(size: 28))
                        .foregroundColor(.yellow)
                        .padding(.top, 6)
                    Text("Защита на паузе")
                        .font(.system(size: 14, weight: .semibold))
                    Text("Осталось: \(vm.formatSeconds(vm.pauseRemaining))")
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundColor(.yellow)
                } else if vm.isGuardActive && !vm.firewallLive {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 28))
                        .foregroundColor(Color(red: 1.0, green: 0.27, blue: 0.23))
                        .padding(.top, 6)
                    Text(vm.isApplying ? "Применяю правила…" : "Фаервол не работает")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(Color(red: 1.0, green: 0.35, blue: 0.32))
                    Text(vm.lastError ?? "Правила не загружены в ядро. Нажмите «Проверить защиту».")
                        .font(.system(size: 10))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        .multilineTextAlignment(.center)
                        .lineLimit(3)
                        .padding(.horizontal, 14)
                } else if vm.isGuardActive {
                    Image(systemName: vm.isVPN ? "checkmark.shield.fill" : "lock.shield.fill")
                        .font(.system(size: 28))
                        .foregroundColor(vm.isVPN ? Color(red: 0.19, green: 0.82, blue: 0.35) : .orange)
                        .padding(.top, 6)
                    Text(vm.isVPN ? "Защита включена" : "Туннеля нет · ИИ заблокированы")
                        .font(.system(size: 14, weight: .semibold))
                    Text(vm.externalIP)
                        .font(.system(size: 18, weight: .medium, design: .monospaced))
                    Text("\(vm.countryName) · маршрут через \(vm.currentInterface)")
                        .font(.system(size: 11))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                } else {
                    Image(systemName: "shield.slash.fill")
                        .font(.system(size: 28))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        .padding(.top, 6)
                    Text("Защита выключена")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(Color(red: 0.8, green: 0.8, blue: 0.82))
                    Text("Прямой трафик к ИИ не блокируется")
                        .font(.system(size: 11))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                }
            }
            .padding(.bottom, 6)

            // MASTER ON / OFF BUTTON (HANDS-ON CONTROL)
            Group {
                if !vm.daemonRunning {
                    Button(action: { vm.installSystemService() }) {
                        HStack(spacing: 6) {
                            if vm.isInstalling {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.black)
                            } else {
                                Image(systemName: "wrench.and.screwdriver.fill")
                                    .font(.system(size: 12, weight: .bold))
                            }
                            Text(vm.isInstalling ? "Установка службы…" : "Установить службу защиты")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(Color.yellow)
                        .foregroundColor(Color(red: 0.1, green: 0.1, blue: 0.1))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                } else if vm.isBreached {
                    Button(action: { vm.resumeBreach() }) {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 12, weight: .bold))
                            Text("Разморозить процессы")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(Color(red: 1.0, green: 0.27, blue: 0.23))
                        .foregroundColor(.white)
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                } else if vm.isPaused {
                    Button(action: { vm.togglePause15() }) {
                        HStack(spacing: 6) {
                            Image(systemName: "play.fill")
                                .font(.system(size: 12, weight: .bold))
                            Text("Возобновить защиту")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(Color(red: 0.19, green: 0.82, blue: 0.35))
                        .foregroundColor(Color(red: 0.08, green: 0.12, blue: 0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                } else if vm.isGuardActive {
                    Button(action: { vm.toggleGuard() }) {
                        HStack(spacing: 6) {
                            Image(systemName: "power")
                                .font(.system(size: 12, weight: .bold))
                            Text("Выключить защиту")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(Color(red: 0.9, green: 0.2, blue: 0.2).opacity(0.18))
                        .foregroundColor(Color(red: 1.0, green: 0.45, blue: 0.42))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color(red: 1.0, green: 0.3, blue: 0.3).opacity(0.4), lineWidth: 1)
                        )
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                } else {
                    Button(action: { vm.toggleGuard() }) {
                        HStack(spacing: 6) {
                            Image(systemName: "shield.fill")
                                .font(.system(size: 12, weight: .bold))
                            Text("Включить защиту")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 32)
                        .background(Color(red: 0.19, green: 0.82, blue: 0.35))
                        .foregroundColor(Color(red: 0.08, green: 0.12, blue: 0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 6)
            .disabled(vm.isApplying || vm.isInstalling)
            .opacity((vm.isApplying || vm.isInstalling) ? 0.6 : 1)

            // 3-Segment Network Bar
            HStack(spacing: 0) {
                StatusCol(label: "VPN", val: vm.isVPN ? "активен" : (vm.tunnelMode == .systemProxy ? "прокси" : "нет"), isOk: vm.isVPN)
                Divider().frame(height: 20).background(Color.white.opacity(0.08))
                StatusCol(label: "Фаервол", val: vm.firewallLive ? "\(vm.pfRuleCount) правил" : (vm.isGuardActive && !vm.isPaused ? "сбой" : "выкл"), isOk: vm.firewallLive)
                Divider().frame(height: 20).background(Color.white.opacity(0.08))
                StatusCol(label: "Заморозка", val: !vm.frozenPIDs.isEmpty ? "\(vm.frozenPIDs.count) проц." : (vm.autoFreezeProcesses ? "готова" : "выкл"), isOk: true)
            }
            .frame(height: 36)
            .background(Color.white.opacity(0.05))
            .cornerRadius(8)
            .padding(.horizontal, 12)

            // VPN Endpoint Status Row
            HStack(spacing: 5) {
                Image(systemName: "link")
                    .font(.system(size: 10))
                    .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                if !vm.customVPNHost.isEmpty {
                    Text("VPN-сервер: \(vm.customVPNHost)")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(Color(red: 0.19, green: 0.82, blue: 0.35))
                    Text("• в белом списке")
                        .font(.system(size: 10))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                } else {
                    Text("VPN: авто (нажмите ⚙️ чтобы добавить ссылку)")
                        .font(.system(size: 10))
                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                }
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.top, 4)
            .padding(.bottom, 2)

            // Selective AI Protection Header
            HStack {
                Text("ЗАЩИЩАЕМЫЕ НЕЙРОСЕТИ (НАЖМИТЕ ДЛЯ ВКЛ/ВЫКЛ)")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.top, 4)
            .padding(.bottom, 3)

            // Selective AI Services with Toggles
            VStack(spacing: 0) {
                ForEach(Array(Self.serviceRows.enumerated()), id: \.element.key) { index, item in
                    if index > 0 {
                        Divider().background(Color.white.opacity(0.08))
                    }
                    SelectableServiceRow(
                        badge: item.badge,
                        name: item.name,
                        isOn: vm.enabledServices[item.key] ?? TargetDomains.defaultEnabledServices.contains(item.key),
                        isProtected: vm.isGuardActive && !vm.isPaused && vm.firewallLive,
                        isBreached: vm.isBreached,
                        onToggle: { vm.toggleService(item.key) }
                    )
                }
            }
            .background(Color.white.opacity(0.05))
            .cornerRadius(8)
            .padding(.horizontal, 12)

            // Real Telemetry or Test Feedback (Replacing Mock Screenshot 3 Text)
            Group {
                if let feedback = vm.testFeedback {
                    HStack(spacing: 6) {
                        Image(systemName: vm.testSuccess == true ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundColor(vm.testSuccess == true ? Color(red: 0.19, green: 0.82, blue: 0.35) : Color.yellow)
                            .font(.system(size: 11))
                        Text(feedback)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundColor(vm.testSuccess == true ? Color(red: 0.19, green: 0.82, blue: 0.35) : Color.yellow)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 4)
                } else if let hint = vm.tunnelHint {
                    Text(hint)
                        .font(.system(size: 10))
                        .foregroundColor(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 14)
                        .padding(.top, 4)
                } else {
                    HStack(spacing: 3) {
                        Text("🛡️ Фаервол: \(vm.pfRuleCount) правил")
                        Text("•")
                        Text("Процессов ИИ: \(vm.protectedProcesses.count)")
                        Text("•")
                        // The counter itself is the reset button, so the line stays within the window.
                        if vm.preventedCount > 0 && vm.daemonRunning {
                            Button(action: { vm.confirmResetStats() }) {
                                HStack(spacing: 2) {
                                    Text("Обрывов VPN: \(vm.preventedCount)")
                                    Image(systemName: "arrow.counterclockwise")
                                        .font(.system(size: 8, weight: .semibold))
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("Обнулить счётчик обрывов VPN")
                            .disabled(vm.isApplying)
                        } else {
                            Text("Обрывов VPN: \(vm.preventedCount)")
                        }
                    }
                    .lineLimit(1)
                    .fixedSize()
                    .font(.system(size: 10))
                    .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                    .padding(.top, 4)
                }
            }

            Spacer()

            // Bottom Action Buttons
            VStack(spacing: 6) {
                HStack(spacing: 8) {
                    if vm.isGuardActive {
                    Button(action: { vm.togglePause15() }) {
                        Text(vm.isPaused ? "Возобновить" : "Пауза 15 мин")
                            .font(.system(size: 12))
                            .frame(maxWidth: .infinity)
                            .frame(height: 28)
                            .background(Color.white.opacity(0.09))
                            .foregroundColor(.white)
                            .cornerRadius(7)
                    }
                    .buttonStyle(.plain)
                    }

                    Button(action: { vm.runSelfTest() }) {
                        HStack(spacing: 5) {
                            if vm.isTesting {
                                ProgressView()
                                    .scaleEffect(0.6)
                            }
                            Text(vm.isTesting ? "Проверка..." : "Проверить защиту")
                                .font(.system(size: 12, weight: .medium))
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 28)
                        .background(Color.white)
                        .foregroundColor(Color(red: 0.11, green: 0.11, blue: 0.12))
                        .cornerRadius(7)
                    }
                    .buttonStyle(.plain)
                }

                Button(action: {
                    if let url = URL(string: "https://t.me/pleaseforbes_brandbot") {
                        NSWorkspace.shared.open(url)
                    }
                }) {
                    HStack(spacing: 6) {
                        Image(systemName: "paperplane.fill")
                            .font(.system(size: 10))
                        Text("Telegram автора: @pleaseforbes_brandbot")
                            .font(.system(size: 12))
                    }
                    .frame(maxWidth: .infinity)
                    .frame(height: 28)
                    .background(Color.white.opacity(0.09))
                    .foregroundColor(.white)
                    .cornerRadius(7)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 10)
        }
    }

    private static let serviceRows: [(key: String, badge: String, name: String)] = [
        ("Claude", "C", "Claude (Desktop / CLI)"),
        ("Cursor", "Cu", "Cursor IDE & Agent"),
        ("ChatGPT", "G", "ChatGPT & Codex"),
        ("Gemini", "Ge", "Gemini & Antigravity"),
        ("Copilot", "Co", "GitHub Copilot"),
        ("VSCode", "VS", "Visual Studio Code"),
        ("Other", "⋯", "Perplexity, OpenRouter…")
    ]

    private var topStatusColor: Color {
        if !vm.daemonRunning { return .yellow }
        if vm.isBreached { return Color(red: 1.0, green: 0.27, blue: 0.23) }
        if vm.isPaused { return .yellow }
        if vm.isGuardActive { return Color(red: 0.19, green: 0.82, blue: 0.35) }
        return Color(red: 0.63, green: 0.63, blue: 0.65)
    }
}

// MARK: - Selectable Service Row (with toggle)
struct SelectableServiceRow: View {
    let badge: String
    let name: String
    let isOn: Bool
    let isProtected: Bool
    let isBreached: Bool
    let onToggle: () -> Void

    var body: some View {
        Button(action: onToggle) {
            HStack(spacing: 8) {
                Text(badge)
                    .font(.system(size: 10, weight: .bold))
                    .frame(width: 18, height: 18)
                    .background(isOn ? Color.white.opacity(0.12) : Color.white.opacity(0.04))
                    .foregroundColor(isOn ? .white : Color(red: 0.5, green: 0.5, blue: 0.5))
                    .cornerRadius(4)

                Text(name)
                    .font(.system(size: 11))
                    .lineLimit(1)
                    .foregroundColor(isOn ? .white : Color(red: 0.5, green: 0.5, blue: 0.5))

                Spacer()

                if isOn {
                    if isBreached {
                        Text("❄️ пауза")
                            .font(.system(size: 10))
                            .foregroundColor(Color(red: 0.4, green: 0.8, blue: 1.0))
                    } else if isProtected {
                        HStack(spacing: 4) {
                            Circle()
                                .fill(Color(red: 0.19, green: 0.82, blue: 0.35))
                                .frame(width: 5, height: 5)
                            Text("защищен")
                                .font(.system(size: 10))
                                .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        }
                    } else {
                        HStack(spacing: 4) {
                            Circle()
                                .fill(Color(red: 0.63, green: 0.63, blue: 0.65).opacity(0.6))
                                .frame(width: 5, height: 5)
                            Text("выбран")
                                .font(.system(size: 10))
                                .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                        }
                    }
                } else {
                    Text("выключен")
                        .font(.system(size: 10))
                        .foregroundColor(Color.gray.opacity(0.6))
                }

                Image(systemName: isOn ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 12))
                    .foregroundColor(isOn ? Color(red: 0.19, green: 0.82, blue: 0.35) : Color.gray.opacity(0.4))
            }
            .frame(height: 25)
            .padding(.horizontal, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Settings Screen
struct SettingsView: View {
    @ObservedObject var vm: RubilnikViewModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button(action: {
                    vm.confirmUninstall = false
                    vm.currentScreen = .main
                }) {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 12, weight: .semibold))
                        Text("Назад")
                            .font(.system(size: 13))
                    }
                    .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                }
                .buttonStyle(.plain)
                Spacer()
                Text("Настройки")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button(action: { NSApp.terminate(nil) }) {
                    Image(systemName: "power")
                        .font(.system(size: 13))
                        .foregroundColor(.gray)
                }
                .buttonStyle(.plain)
            }
            .frame(height: 38)
            .padding(.horizontal, 14)
            .overlay(Divider().background(Color.white.opacity(0.08)), alignment: .bottom)

            ScrollView {
                VStack(spacing: 12) {
                    // VPN Configuration Box
                    VStack(alignment: .leading, spacing: 6) {
                        Text("ВАШ VPN-СЕРВЕР (БЕЛЫЙ СПИСОК)")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))

                        VStack(alignment: .leading, spacing: 6) {
                            Text("Вставьте ссылку VLESS, Shadowsocks, Trojan, VMess или IP:порт вашего VPN. Rubilnik сохранит только адрес сервера (без ключей из ссылки) и разрешит к нему трафик в обход блокировки. Пустое поле + «Применить» убирает сервер.")
                                .font(.system(size: 10))
                                .foregroundColor(Color(red: 0.7, green: 0.7, blue: 0.72))

                            HStack {
                                TextField("vless://... или 203.0.113.10:443", text: $vm.vpnInputText)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 11, design: .monospaced))
                                    .padding(6)
                                    .background(Color.white.opacity(0.08))
                                    .cornerRadius(6)

                                Button(action: { vm.saveCustomVPN(vm.vpnInputText) }) {
                                    Text("Применить")
                                        .font(.system(size: 11, weight: .medium))
                                        .padding(.horizontal, 10)
                                        .frame(height: 26)
                                        .background(Color.white.opacity(0.15))
                                        .foregroundColor(.white)
                                        .cornerRadius(6)
                                }
                                .buttonStyle(.plain)
                            }

                            if let notice = vm.vpnNotice {
                                Text(notice)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundColor(vm.vpnNoticeIsError ? Color(red: 1.0, green: 0.35, blue: 0.32) : Color(red: 0.19, green: 0.82, blue: 0.35))
                                    .fixedSize(horizontal: false, vertical: true)
                            } else if !vm.customVPNHost.isEmpty {
                                HStack(spacing: 4) {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundColor(Color(red: 0.19, green: 0.82, blue: 0.35))
                                        .font(.system(size: 9))
                                    Text("Хост: \(vm.customVPNHost) • IP: \(vm.customVPNIPs.isEmpty ? "не резолвится" : vm.customVPNIPs.joined(separator: ", "))")
                                        .font(.system(size: 10))
                                        .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
                                        .lineLimit(1)
                                }
                            }
                        }
                        .padding(10)
                        .background(Color.white.opacity(0.05))
                        .cornerRadius(8)
                    }
                    .onAppear {
                        vm.vpnInputText = vm.customVPNHost
                    }

                    // Security Policies
                    VStack(alignment: .leading, spacing: 6) {
                        Text("ПОЛИТИКА БЕЗОПАСНОСТИ")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))

                        VStack(spacing: 0) {
                            ToggleRow(
                                title: "Авто-заморозка процессов",
                                subtitle: "SIGSTOP для выбранных ИИ при обрыве туннеля",
                                isOn: Binding(get: { vm.autoFreezeProcesses }, set: { vm.setAutoFreeze($0) })
                            )
                            .disabled(!vm.daemonRunning)
                            Divider().background(Color.white.opacity(0.08))
                            ToggleRow(title: "Звук уведомлений", subtitle: "При обрыве и восстановлении туннеля", isOn: $vm.soundAlerts)
                            Divider().background(Color.white.opacity(0.08))
                            ToggleRow(title: "Показывать внешний IP", subtitle: "Запрос к ipapi.co при смене маршрута. Больше приложение никуда не обращается", isOn: $vm.showExternalIP)
                        }
                        .background(Color.white.opacity(0.05))
                        .cornerRadius(8)
                    }

                    // Tunnel & Daemon Info
                    VStack(alignment: .leading, spacing: 6) {
                        Text("АКТИВНЫЙ ТУННЕЛЬ И ДЕМОН")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))

                        VStack(alignment: .leading, spacing: 4) {
                            Text("Интерфейс: \(vm.currentInterface)")
                            Text("Режим: \(vm.tunnelMode.rawValue)")
                            Text("VPN активен: \(vm.isVPN ? "Да" : "Нет")")
                            Text("Демон: \(!vm.daemonRunning ? "не установлен" : (vm.isGuardActive ? "работает" : "спит до включения защиты"))")
                            Text("Правил в ядре: \(vm.pfRuleCount)")
                            Text("Фаервол фильтрует: \(vm.firewallLive ? "Да" : "Нет")")
                        }
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(Color(red: 0.8, green: 0.8, blue: 0.82))
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.white.opacity(0.05))
                        .cornerRadius(8)
                    }

                    // Full Uninstall Box
                    VStack(alignment: .leading, spacing: 6) {
                        Text("УДАЛЕНИЕ")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))

                        VStack(alignment: .leading, spacing: 8) {
                            if vm.confirmUninstall {
                                Text("Удалить правила фаервола, фоновую службу, утилиту `rubilnik`, логи и приложение Rubilnik.app?")
                                    .font(.system(size: 10))
                                    .foregroundColor(Color(red: 0.85, green: 0.85, blue: 0.87))
                                    .fixedSize(horizontal: false, vertical: true)
                                HStack(spacing: 8) {
                                    Button(action: {
                                        vm.confirmUninstall = false
                                        vm.uninstallSystemService()
                                    }) {
                                        Text(vm.isInstalling ? "Удаление…" : "Да, удалить")
                                            .font(.system(size: 11, weight: .semibold))
                                            .frame(maxWidth: .infinity)
                                            .frame(height: 26)
                                            .background(Color(red: 0.9, green: 0.2, blue: 0.2))
                                            .foregroundColor(.white)
                                            .cornerRadius(6)
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(vm.isInstalling)

                                    Button(action: { vm.confirmUninstall = false }) {
                                        Text("Отмена")
                                            .font(.system(size: 11, weight: .medium))
                                            .frame(maxWidth: .infinity)
                                            .frame(height: 26)
                                            .background(Color.white.opacity(0.1))
                                            .foregroundColor(.white)
                                            .cornerRadius(6)
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(vm.isInstalling)
                                }
                            } else {
                                Button(action: { vm.confirmUninstall = true }) {
                                    HStack(spacing: 6) {
                                        Image(systemName: "trash")
                                            .font(.system(size: 11))
                                        Text(vm.isInstalling ? "Удаление…" : "Удалить Rubilnik с Mac")
                                            .font(.system(size: 11, weight: .medium))
                                    }
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 28)
                                    .background(Color(red: 0.9, green: 0.2, blue: 0.2).opacity(0.16))
                                    .foregroundColor(Color(red: 1.0, green: 0.45, blue: 0.42))
                                    .cornerRadius(6)
                                }
                                .buttonStyle(.plain)
                                .disabled(vm.isInstalling)
                            }

                            if let uninstallError = vm.uninstallError {
                                Text(uninstallError)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundColor(Color(red: 1.0, green: 0.35, blue: 0.32))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(10)
                        .background(Color.white.opacity(0.05))
                        .cornerRadius(8)
                    }
                }
                .padding(12)
            }
        }
    }
}

struct ToggleRow: View {
    let title: String
    let subtitle: String
    @Binding var isOn: Bool

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 11, weight: .medium))
                Text(subtitle)
                    .font(.system(size: 9))
                    .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
            }
            Spacer()
            Toggle("", isOn: $isOn)
                .toggleStyle(.switch)
                .labelsHidden()
                .scaleEffect(0.7)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
    }
}

struct StatusCol: View {
    let label: String
    let val: String
    let isOk: Bool

    var body: some View {
        VStack(spacing: 2) {
            Text(label)
                .font(.system(size: 10))
                .foregroundColor(Color(red: 0.63, green: 0.63, blue: 0.65))
            Text(val)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(isOk ? .white : Color(red: 1.0, green: 0.27, blue: 0.23))
        }
        .frame(maxWidth: .infinity)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var statusItem: NSStatusItem!
    private var window: NSWindow!
    private var viewModel: RubilnikViewModel!

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        viewModel = RubilnikViewModel()

        let contentView = PopoverContentView(vm: viewModel)
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 340, height: 572),
            styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.center()
        window.title = "Rubilnik"
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.backgroundColor = NSColor(red: 0.11, green: 0.11, blue: 0.12, alpha: 1.0)
        window.isMovableByWindowBackground = true
        window.contentViewController = NSHostingController(rootView: contentView)
        window.delegate = self

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.title = "🛡️ Rubilnik"
            button.action = #selector(toggleWindow)
            button.target = self
        }

        buildMainMenu()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    /// An app started without a nib has no menu bar at all, and with it no ⌘Q, ⌘W or — what
    /// matters most here — ⌘V to paste the VPN link into the settings field.
    private func buildMainMenu() {
        let mainMenu = NSMenu()

        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Скрыть Rubilnik", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Завершить Rubilnik", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let editMenu = NSMenu(title: "Правка")
        editMenu.addItem(withTitle: "Отменить", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = editMenu.addItem(withTitle: "Повторить", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Скопировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Выбрать все", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let windowMenu = NSMenu(title: "Окно")
        windowMenu.addItem(withTitle: "Закрыть окно", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(withTitle: "Свернуть", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")

        for menu in [appMenu, editMenu, windowMenu] {
            let item = NSMenuItem()
            item.submenu = menu
            mainMenu.addItem(item)
        }
        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
    }

    @objc private func toggleWindow() {
        if window.isVisible {
            window.orderOut(nil)
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        return true
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }
}

// MARK: - Documentation screenshots

/// `RubilnikApp --snapshots <dir>` renders every screen with demo data into PNG files and exits.
/// Nothing is installed, started or contacted; the values shown are examples, not this Mac's state.
@MainActor
enum SnapshotRenderer {
    private static func settle(_ seconds: TimeInterval = 0.5) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }

    private static func demoProcesses() -> [ProcessInfoItem] {
        (0..<15).map { ProcessInfoItem(pid: Int32(4100 + $0), ppid: 1, name: $0 < 9 ? "Claude Helper" : "Antigravity IDE Helper", category: $0 < 9 ? "Claude" : "Gemini") }
    }

    private static func baseModel() -> RubilnikViewModel {
        let vm = RubilnikViewModel(preview: true)
        vm.daemonRunning = true
        vm.currentInterface = "utun4"
        vm.isVPN = true
        vm.tunnelMode = .tun
        vm.externalIP = "203.0.113.24"
        vm.countryName = "🇳🇱 Netherlands"
        vm.preventedCount = 4
        vm.protectedProcesses = demoProcesses()
        vm.enabledServices = ["Claude": true, "Cursor": true, "ChatGPT": false, "Gemini": true, "Copilot": false, "VSCode": true, "Other": false]
        vm.customVPNHost = "vpn.example.org"
        vm.customVPNEndpoint = "vpn.example.org"
        vm.customVPNIPs = ["203.0.113.80"]
        vm.vpnInputText = "vpn.example.org"
        return vm
    }

    private static func protected() -> RubilnikViewModel {
        let vm = baseModel()
        vm.isGuardActive = true
        vm.pfRuleCount = 46
        vm.firewallLive = true
        return vm
    }

    static func run(outputDirectory: String) {
        NSApp.setActivationPolicy(.accessory)
        try? FileManager.default.createDirectory(atPath: outputDirectory, withIntermediateDirectories: true)

        var screens: [(String, RubilnikViewModel)] = []

        screens.append(("01-protection-on", protected()))

        let off = baseModel()
        screens.append(("02-protection-off", off))

        let breach = protected()
        breach.isBreached = true
        breach.isVPN = false
        breach.currentInterface = "en0"
        breach.tunnelMode = .none
        breach.externalIP = "198.51.100.7"
        breach.countryName = "страна не определена"
        breach.frozenPIDs = breach.protectedProcesses.map { $0.pid }
        breach.preventedCount = 5
        screens.append(("03-vpn-dropped", breach))

        let paused = baseModel()
        paused.isGuardActive = true
        paused.isPaused = true
        paused.pauseRemaining = 14 * 60 + 37
        screens.append(("04-paused", paused))

        let noTunnel = protected()
        noTunnel.isVPN = false
        noTunnel.currentInterface = "en0"
        noTunnel.tunnelMode = .none
        noTunnel.externalIP = "198.51.100.7"
        noTunnel.countryName = "страна не определена"
        screens.append(("05-no-tunnel", noTunnel))

        let tested = protected()
        tested.testSuccess = true
        tested.testFeedback = "Зонд: прямое соединение с 160.79.104.10 через en0 отклонено."
        screens.append(("06-self-test-passed", tested))

        let broken = baseModel()
        broken.isGuardActive = true
        broken.lastError = "Правила загружены, но прямой трафик к ИИ НЕ блокируется (en0)"
        screens.append(("07-firewall-failure", broken))

        let notInstalled = RubilnikViewModel(preview: true)
        notInstalled.enabledServices = ["Claude": true, "Cursor": true, "ChatGPT": true]
        screens.append(("08-not-installed", notInstalled))

        let settings = protected()
        settings.currentScreen = .settings
        screens.append(("09-settings", settings))

        for (name, model) in screens {
            let host = NSHostingView(rootView: PopoverContentView(vm: model))
            host.frame = NSRect(x: 0, y: 0, width: 340, height: 572)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: .darkAqua)
            window.backgroundColor = NSColor(red: 0.11, green: 0.11, blue: 0.12, alpha: 1.0)
            window.contentView = host
            window.setFrameOrigin(NSPoint(x: -20000, y: -20000))
            window.orderFrontRegardless()
            settle()
            host.layoutSubtreeIfNeeded()
            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { continue }
            host.cacheDisplay(in: host.bounds, to: rep)
            if let png = rep.representation(using: .png, properties: [:]) {
                let path = (outputDirectory as NSString).appendingPathComponent("rubilnik-\(name).png")
                try? png.write(to: URL(fileURLWithPath: path))
                print("wrote \(path) \(rep.pixelsWide)x\(rep.pixelsHigh)")
            }
            window.orderOut(nil)
        }
    }
}

@main
struct RubilnikMain {
    @MainActor
    static func main() {
        let app = NSApplication.shared
        if let flag = CommandLine.arguments.firstIndex(of: "--snapshots"), CommandLine.arguments.count > flag + 1 {
            SnapshotRenderer.run(outputDirectory: CommandLine.arguments[flag + 1])
            exit(0)
        }
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
