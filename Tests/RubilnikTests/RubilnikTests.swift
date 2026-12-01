import Testing
import Foundation
@testable import RubilnikCore

@Test func matchesOnlyRealAIProcesses() {
    let cat = ProcessManager.category(forExecutablePath:)
    #expect(cat("/Applications/Claude.app/Contents/MacOS/Claude") == "Claude")
    #expect(cat("/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)") == "Claude")
    #expect(cat("/Users/me/.local/bin/claude") == "Claude")
    #expect(cat("/Applications/Cursor.app/Contents/MacOS/Cursor") == "Cursor")
    #expect(cat("/opt/homebrew/bin/codex") == "ChatGPT")
    #expect(cat("/Applications/Antigravity IDE.app/Contents/MacOS/Electron") == "Gemini")
    #expect(cat("/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper (Renderer).app/Contents/MacOS/Antigravity IDE Helper (Renderer)") == "Gemini")
    #expect(cat("/Users/me/.gemini/bin/agy") == "Gemini")
    // System text-input service whose name merely contains "cursor".
    #expect(cat("/System/Library/PrivateFrameworks/TextInputUIMacHelper.framework/Versions/A/XPCServices/CursorUIViewService.xpc/Contents/MacOS/CursorUIViewService") == nil)
    // A directory named after an AI tool does not make its contents a target.
    #expect(cat("/Users/me/.claude/tools/rg") == nil)
    #expect(cat("/Users/me/claude-projects/build/server") == nil)
    #expect(cat("/usr/local/bin/rubilnik") == nil)
    #expect(cat("/bin/zsh") == nil)
}

@Test func doesNotCollectShellsOrOwnChildrenInsideIDE() {
    let tree: [Int32: (ppid: Int32, comm: String, stat: String)] = [
        1: (0, "/sbin/launchd", "Ss"),
        100: (1, "/Applications/Antigravity IDE.app/Contents/MacOS/Electron", "S"),
        101: (100, "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper.app/Contents/MacOS/Antigravity IDE Helper", "S"),
        102: (101, "/Users/me/.gemini/bin/language_server_macos_arm64", "S"),
        103: (101, "/bin/zsh", "S"),
        104: (103, "/Users/me/bin/git", "S"),
        105: (103, "/usr/local/bin/rubilnik", "S+"),
        106: (105, "/bin/ps", "R+"),
        200: (1, "/bin/zsh", "Ss"),
        999: (1, "/Library/Application Support/Rubilnik/rubilnik-daemon", "Ss")
    ]

    // Daemon scan (currentPID 999 under launchd): AI app, helper and language server are protected,
    // while integrated terminal shells and tools launched inside them stay untouched.
    let daemonFound = ProcessManager.collectProtectedProcesses(from: tree, categories: ["Gemini"], sparing: nil, currentPID: 999)
    let daemonPIDs = Set(daemonFound.map(\.pid))
    #expect(daemonPIDs == [100, 101, 102])

    // CLI scan run inside the IDE terminal (currentPID 105): its own `ps` child (106) is not reported either.
    let cliFound = ProcessManager.collectProtectedProcesses(from: tree, categories: ["Gemini"], sparing: nil, currentPID: 105)
    let cliPIDs = Set(cliFound.map(\.pid))
    #expect(cliPIDs.contains(102))
    #expect(!cliPIDs.contains(103))
    #expect(!cliPIDs.contains(105))
    #expect(!cliPIDs.contains(106))
    #expect(!cliPIDs.contains(200))
}

@Test func allServiceKeysHaveProcessMatchers() {
    let matcherKeys = Set(ProcessManager.matchers.map(\.category))
    #expect(Set(TargetDomains.allServiceKeys) == matcherKeys)
}

@Test func parsesVariousVPNEndpointFormats() {
    #expect(TargetDomains.parseEndpointHost(from: "203.0.113.10:443") == "203.0.113.10")
    #expect(TargetDomains.parseEndpointHost(from: "vless://uuid-1234@vpn.example.org:443?security=reality#MyVPN") == "vpn.example.org")
    #expect(TargetDomains.parseEndpointHost(from: "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@198.51.100.42:8388#Server") == "198.51.100.42")
    #expect(TargetDomains.parseEndpointHost(from: "trojan://password@proxy.example.net:443") == "proxy.example.net")
    #expect(TargetDomains.parseEndpointHost(from: "   192.0.2.1   ") == "192.0.2.1")
}

@Test func rulesAllowTunnelOnlyAndRefuseTheRest() {
    let rules = PFController.shared.generateRules(
        targetIPs: ["160.79.104.0/23", "2607:6bc0::/48"],
        vpnEndpoints: ["203.0.113.7"],
        utunInterfaces: ["utun0", "utun4"]
    )
    let lines = rules.components(separatedBy: "\n")
    #expect(lines.contains("table <rubilnik_ai_targets> persist { 160.79.104.0/23, 2607:6bc0::/48 }"))
    #expect(lines.contains("table <rubilnik_vpn_endpoints> persist { 203.0.113.7 }"))
    #expect(lines.contains("pass out quick on { utun0, utun4 } to <rubilnik_ai_targets> no state"))
    // The refusal is not limited to a protocol or address family, and comes after the tunnel pass.
    let pass = lines.firstIndex { $0.hasPrefix("pass out quick on") }!
    let block = lines.firstIndex(of: "block return out quick to <rubilnik_ai_targets>")!
    #expect(pass < block)
    #expect(!rules.contains("keep state"))
}

@Test func emptyEndpointTableIsStillValid() {
    let rules = PFController.shared.generateRules(targetIPs: ["1.2.3.4"])
    #expect(rules.contains("table <rubilnik_vpn_endpoints> persist\n"))
}

@Test func anchorLivesUnderTheEvaluatedWildcard() {
    // A top-level anchor is never evaluated by the stock main ruleset.
    #expect(PFController.anchorName.hasPrefix("com.apple/"))
}

@Test func serviceSelectionControlsRanges() {
    let claudeOnly = TargetDomains.staticCIDRs(for: ["Claude"])
    #expect(claudeOnly.contains("160.79.104.0/23"))
    #expect(claudeOnly.contains("104.16.0.0/13"))
    #expect(!claudeOnly.contains("142.250.0.0/15"))

    let geminiOnly = TargetDomains.staticCIDRs(for: ["Gemini"])
    #expect(geminiOnly.contains("142.250.0.0/15"))
    #expect(!geminiOnly.contains("104.16.0.0/13"))

    #expect(TargetDomains.staticCIDRs(for: []).isEmpty)
    #expect(TargetDomains.hosts(for: ["Copilot"]).contains("api.githubcopilot.com"))
}

@Test func parsesPfEnableToken() {
    #expect(PFController.parseToken("pf enabled\nToken : 1234567890123\n") == "1234567890123")
    #expect(PFController.parseToken("pfctl: pf already enabled") == nil)
}

@Test func privateAddressesAreNotVPNEndpoints() {
    #expect(NetworkGuard.isPrivateIPv4([192, 168, 1, 1]))
    #expect(NetworkGuard.isPrivateIPv4([10, 0, 0, 1]))
    #expect(NetworkGuard.isPrivateIPv4([100, 64, 0, 1]))
    #expect(!NetworkGuard.isPrivateIPv4([203, 0, 113, 7]))
}

@Test func mutatingCommandsAreNotReadOnly() {
    #expect(IPCCommand.status.isReadOnly)
    #expect(!IPCCommand.disableGuard.isReadOnly)
    #expect(!IPCCommand.freeze.isReadOnly)
}

// MARK: - Regressions found by the live audit

private func openFileDescriptors() -> Int {
    (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1
}

/// The daemon polls from a thread that never drains an autorelease pool. Each helper spawn used to
/// lose a descriptor there, and after a few minutes the daemon could not start pfctl any more.
@Test func spawningHelpersDoesNotLeakDescriptors() {
    final class Box: @unchecked Sendable { var before = 0; var after = 0 }
    let box = Box()
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        _ = NetworkGuard.shared.checkRoute() // warm-up: lazily opened descriptors do not count
        box.before = openFileDescriptors()
        for _ in 0..<25 {
            _ = NetworkGuard.shared.checkRoute()
            _ = ProcessManager.shared.scanProtectedProcesses()
            _ = PFController.shared.checkAnchorRules()
            _ = NetworkGuard.shared.checkSystemProxyActive()
        }
        box.after = openFileDescriptors()
        done.signal()
    }
    done.wait()
    #expect(box.after - box.before <= 4, "descriptors grew from \(box.before) to \(box.after)")
}

@Test func endpointParsingNeverYieldsRuleSyntax() {
    // Legacy Shadowsocks: the whole body is base64("method:password@host:port").
    #expect(TargetDomains.parseEndpointHost(from: "ss://YWVzLTI1Ni1nY206cGFzc0AxLjIuMy40OjQ0Mw==#name") == "1.2.3.4")
    // VMess: base64(JSON) with the server in "add".
    let vmess = "vmess://" + Data(#"{"v":"2","add":"vpn.example.org","port":"443","id":"x"}"#.utf8).base64EncodedString()
    #expect(TargetDomains.parseEndpointHost(from: vmess) == "vpn.example.org")
    #expect(TargetDomains.parseEndpointHost(from: "http://203.0.113.83:2096/abc/def") == "203.0.113.83")
    #expect(TargetDomains.parseEndpointHost(from: "[2001:db8::1]:443") == "2001:db8::1")

    // Anything that is not a plain host is rejected instead of being written into a pf table.
    for hostile in ["1.2.3.4 } pass out quick all #", "a.b\npass out all", "any", "{ 0.0.0.0/0 }", "0.0.0.0/0", "<rubilnik_ai_targets>", "ss://!!!!", ""] {
        #expect(TargetDomains.parseEndpointHost(from: hostile) == nil, "accepted: \(hostile)")
    }
    #expect(TargetDomains.resolveEndpointIPs(input: "no-such-host.invalid").ips.isEmpty)
    #expect(TargetDomains.resolveEndpointIPs(input: "vless://id@203.0.113.9:443?x=1#n").ips == ["203.0.113.9"])
}

@Test func aiHostsCannotBeAllowListedAsVPN() {
    #expect(TargetDomains.isProtectedAIHost("claude.ai"))
    #expect(TargetDomains.isProtectedAIHost("API.Anthropic.com"))
    #expect(TargetDomains.isProtectedAIHost("edge.chatgpt.com"))
    #expect(!TargetDomains.isProtectedAIHost("vpn.example.org"))
    #expect(!TargetDomains.isProtectedAIHost("notclaude.ai"))
}

@Test func probeDistinguishesBlockedFromUntested() {
    // A nonexistent interface cannot be probed; that must not read as "blocked".
    #expect(NetworkGuard.shared.probeDirect(ip: "192.0.2.1", interface: "nosuchif0") == .unavailable)
    // Nothing listens on the discard port of loopback: a real, refused attempt.
    #expect(NetworkGuard.shared.probeDirect(ip: "127.0.0.1", port: 9, interface: "lo0", timeout: 0.3) == .blocked)
}

@Test func slowDNSCannotStallTheFirewall() {
    // Names are looked up in parallel under one deadline, so a dead resolver costs seconds, not minutes.
    let started = Date()
    let ips = TargetDomains.resolve(hosts: (0..<12).map { "no-such-host-\($0).invalid" }, timeout: 3)
    #expect(ips.isEmpty)
    #expect(Date().timeIntervalSince(started) < 4)
    #expect(TargetDomains.resolve(hosts: []).isEmpty)
    #expect(TargetDomains.resolve(hosts: ["203.0.113.9"]) == ["203.0.113.9"])
}

@Test func probeTargetSkipsIPv6AndFakeIPs() {
    #expect(TargetDomains.probeIPv4(among: ["2606:4700::1", "198.18.0.5", "198.19.3.3", "104.18.2.2"], services: ["Cursor"]) == "104.18.2.2")
    // Nothing usable resolved: Claude has a static address to aim at, the others do not.
    #expect(TargetDomains.probeIPv4(among: ["198.18.0.5"], services: ["Claude"]) == "160.79.104.10")
    #expect(TargetDomains.probeIPv4(among: [], services: ["Cursor"]) == nil)
}

@Test func silentProbeIsNotReportedAsBlocked() {
    // 192.0.2.0/24 is reserved for documentation and never answers: no refusal means no proof.
    // (With no route to it at all the attempt fails at once, which does count as "cannot leave".)
    let result = NetworkGuard.shared.probeDirect(ip: "192.0.2.1", interface: "lo0", timeout: 0.3)
    #expect(result != .connected)
}

@Test func systemInstallerEscapesPathsAndGeneratesValidScripts() {
    #expect(SystemInstaller.shellQuote("/Volumes/My App/It's.app") == "'/Volumes/My App/It'\\''s.app'")
    #expect(SystemInstaller.appleScriptEscape("a\"b\\c") == "a\\\"b\\\\c")
    #expect(SystemInstaller.launchdPlistContent.contains("<string>com.pleaseforbes.rubilnik</string>"))
    #expect(SystemInstaller.launchdPlistContent.contains(RubilnikSocketConfig.standardSocketPath))
    #expect(SystemInstaller.launchdPlistContent.contains(SystemInstaller.daemonInstallPath))

    let withCopy = SystemInstaller.installScript(
        daemonSource: "/Volumes/Rubilnik/Rubilnik.app/Contents/MacOS/rubilnik-daemon",
        cliSource: "/Volumes/Rubilnik/Rubilnik.app/Contents/MacOS/rubilnik",
        appBundleToCopy: "/Volumes/Rubilnik/Rubilnik.app",
        consoleUser: "alice"
    )
    #expect(withCopy.contains("cp -R '/Volumes/Rubilnik/Rubilnik.app' /Applications/"))
    #expect(withCopy.contains("chown -R 'alice:staff' '/Applications/Rubilnik.app'"))
    #expect(withCopy.contains("launchctl bootstrap system"))

    let withoutCopy = SystemInstaller.installScript(
        daemonSource: "/Applications/Rubilnik.app/Contents/MacOS/rubilnik-daemon",
        cliSource: "/Applications/Rubilnik.app/Contents/MacOS/rubilnik",
        appBundleToCopy: nil
    )
    #expect(!withoutCopy.contains("cp -R"))

    let uninstall = SystemInstaller.uninstallScript(removeAppBundle: true)
    #expect(uninstall.contains("/sbin/pfctl -a '\(PFController.anchorName)' -F all"))
    #expect(uninstall.contains("rm -rf '/Applications/Rubilnik.app'"))
}

@Test func resetStatsIsAMutatingCommand() throws {
    // Zeroing the counter changes saved state, so only the console user or root may send it.
    #expect(!IPCCommand.resetStats.isReadOnly)
    let data = try JSONEncoder().encode(IPCCommand.resetStats)
    if case .resetStats = try JSONDecoder().decode(IPCCommand.self, from: data) {} else { Issue.record("round trip failed") }
}

@Test func shortTunnelBlinksAreNotDrops() {
    var watch = TunnelWatch()
    func step(_ up: Bool, _ t: Double, breached: Bool = false, live: Bool = true) -> TunnelWatch.Event {
        watch.update(isVPN: up, live: live, breached: breached, now: t)
    }
    #expect(step(true, 0) == .none)
    // Two seconds without a tunnel, as in most entries of a real log.
    #expect(step(false, 1) == .none)
    #expect(step(false, 3) == .none)
    #expect(step(true, 3.5) == .none)
    // The clock starts afresh, and a lasting loss is still caught, once.
    #expect(step(false, 4) == .none)
    #expect(step(false, 7.5) == .none)
    #expect(step(false, 8) == .dropped)
    #expect(step(false, 8.5, breached: true) == .none)
    #expect(step(true, 9, breached: true) == .restored)
    // Switched on with the VPN already down: nothing dropped.
    watch.reset()
    #expect(step(false, 10) == .none)
    #expect(step(false, 60) == .none)
    // Lost during a pause: not a drop after the pause ends either.
    #expect(step(true, 61) == .none)
    #expect(step(false, 62, live: false) == .none)
    #expect(step(false, 70) == .none)
}

@Test func recognisesVSCode() {
    let cat = ProcessManager.category(forExecutablePath:)
    #expect(cat("/Applications/Visual Studio Code.app/Contents/MacOS/Code") == "VSCode")
    #expect(cat("/Applications/Visual Studio Code - Insiders.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper") == "VSCode")
    #expect(cat("/Users/me/bin/code") == nil)
    // AI extensions keep their own category.
    #expect(cat("/Users/me/.vscode/extensions/anthropic.claude-code-2/resources/native-binary/claude") == "Claude")
}

/// Stand-ins at the real install paths of apps nobody has to own: found by the real process scan,
/// stopped and continued with real signals.
@Suite(.serialized) struct Doubles {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("rbl-\(UUID().uuidString)")

    private func build(_ relative: String) throws -> String {
        let out = dir.appendingPathComponent(relative)
        try FileManager.default.createDirectory(at: out.deletingLastPathComponent(), withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("double.c")
        try "#include <unistd.h>\nint main(){sleep(60);return 0;}\n".write(to: src, atomically: true, encoding: .utf8)
        #expect(Shell.run("/usr/bin/cc", [src.path, "-o", out.path])?.status == 0)
        return out.path
    }

    private func stat(_ pid: Int32) -> String { Shell.run("/bin/ps", ["-o", "stat=", "-p", "\(pid)"])?.out ?? "" }

    @Test(arguments: [("Cursor.app/Contents/MacOS/Cursor", "Cursor"), ("Codex.app/Contents/MacOS/Codex", "ChatGPT"),
                      ("bin/codex", "ChatGPT"), ("bin/cursor-agent", "Cursor"),
                      ("Visual Studio Code.app/Contents/MacOS/Code", "VSCode")])
    func appIsFoundFrozenAndThawed(path: String, category: String) throws {
        defer { try? FileManager.default.removeItem(at: dir) }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: try build(path))
        try task.run()
        defer { task.terminate(); kill(task.processIdentifier, SIGKILL) }
        usleep(300_000)
        let pid = task.processIdentifier
        let all = Shell.run("/bin/ps", ["-o", "pid=,ppid=,stat=,comm=", "-p", "\(pid)"])?.out ?? ""
        let cols = all.split(separator: " ", maxSplits: 3).map(String.init)
        try #require(cols.count == 4)
        let comm = cols[3].trimmingCharacters(in: .whitespacesAndNewlines)
        let found = ProcessManager.collectProtectedProcesses(from: [pid: (1, comm, cols[2])], categories: [category], currentPID: 999_999)
        #expect(found.map(\.pid) == [pid])
        let manager = ProcessManager()
        #expect(manager.stop([pid]) == [pid])
        usleep(100_000)
        #expect(stat(pid).hasPrefix("T"))
        manager.resumeProcesses()
        usleep(100_000)
        #expect(!stat(pid).hasPrefix("T") && !stat(pid).isEmpty)
    }

    @Test func terminalProgramIsNeverFrozen() throws {
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = try build("bin/claude")
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/script") // runs its child on a pseudo-terminal
        task.arguments = ["-q", "/dev/null", path]
        task.standardInput = Pipe()
        task.standardOutput = Pipe()
        try task.run()
        usleep(500_000)
        let line = (Shell.run("/bin/ps", ["-axo", "pid=,ppid="])?.out ?? "").components(separatedBy: "\n")
            .map { $0.split(separator: " ") }.first { $0.count == 2 && Int32($0[1]) == task.processIdentifier }
        let pid = try #require(line.flatMap { Int32($0[0]) })
        defer { kill(pid, SIGKILL); task.terminate() }
        #expect(ProcessManager().freezeProcesses([pid]).isEmpty)
        #expect(!stat(pid).hasPrefix("T"))
    }
}

/// Paths taken from a running Codex: it ships inside ChatGPT.app together with its CLI.
@Test func recognisesCodexInsideChatGPT() {
    let cat = ProcessManager.category(forExecutablePath:)
    #expect(cat("/Applications/ChatGPT.app/Contents/MacOS/ChatGPT") == "ChatGPT")
    #expect(cat("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex") == "ChatGPT")
    let tree: [Int32: (ppid: Int32, comm: String, stat: String)] = [
        10: (1, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", "S"),
        11: (10, "/Users/me/.codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService", "S"),
        12: (10, "/Users/me/Library/Application Support/Codex/runtime/bin/node", "S"),
        20: (1, "/Applications/Claude.app/Contents/MacOS/Claude", "S")
    ]
    let found = ProcessManager.collectProtectedProcesses(from: tree, categories: ["ChatGPT"], currentPID: 999_999)
    #expect(found.map(\.pid) == [10, 11, 12])
}

@Test func copilotRotatingAddressesAreCoveredWithoutCuttingOffGitHub() {
    for key in ["Copilot", "VSCode"] {
        let ranges = TargetDomains.staticCIDRs(for: [key])
        #expect(ranges.isSuperset(of: ["140.82.112.22/32", "140.82.114.21/32", "20.199.39.224/32", "20.250.119.64/32", "4.225.11.192/32"]))
        #expect(!ranges.contains("140.82.112.0/20"))
        #expect(PFController.shared.generateRules(targetIPs: ranges).contains("140.82.113.21/32"))
    }
}
