import Foundation

public enum PrivilegedInstallResult: Sendable, Equatable {
    case succeeded(copiedToApplications: Bool)
    case cancelled
    case failed(String)
}

/// Installs or removes the root LaunchDaemon, CLI binary and pf state via macOS's native
/// Touch ID / administrator password prompt, so users never need Terminal or `.command` files.
public enum SystemInstaller {
    public static let cliInstallPath = "/usr/local/bin/rubilnik"
    public static let daemonInstallPath = RubilnikSocketConfig.supportDirectory + "/rubilnik-daemon"
    public static let appInstallPath = "/Applications/Rubilnik.app"

    public static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func appleScriptEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    public static func bundledBinaries(
        in directory: URL? = Bundle.main.executableURL?.deletingLastPathComponent()
    ) -> (daemon: String, cli: String)? {
        guard let directory else { return nil }
        let daemon = directory.appendingPathComponent("rubilnik-daemon").path
        let cli = directory.appendingPathComponent("rubilnik").path
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: daemon), fm.isExecutableFile(atPath: cli) else { return nil }
        return (daemon, cli)
    }

    public static let launchdPlistContent: String = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.pleaseforbes.rubilnik</string>
        <key>ProgramArguments</key>
        <array>
            <string>\(daemonInstallPath)</string>
        </array>
        <key>Sockets</key>
        <dict>
            <key>Listeners</key>
            <dict>
                <key>SockPathName</key>
                <string>\(RubilnikSocketConfig.standardSocketPath)</string>
                <key>SockPathMode</key>
                <integer>438</integer>
            </dict>
        </dict>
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
    """

    public static func installScript(
        daemonSource: String,
        cliSource: String,
        appBundleToCopy: String? = nil,
        consoleUser: String = NSUserName()
    ) -> String {
        let plistPath = shellQuote(RubilnikSocketConfig.launchdPlistPath)
        let supportDir = shellQuote(RubilnikSocketConfig.supportDirectory)
        let daemonDst = shellQuote(daemonInstallPath)
        let cliDst = shellQuote(cliInstallPath)
        let sockPath = shellQuote(RubilnikSocketConfig.standardSocketPath)
        let daemonSrc = shellQuote(daemonSource)
        let cliSrc = shellQuote(cliSource)

        var lines: [String] = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            "if [ \"$(uname -m)\" != \"arm64\" ]; then",
            "    echo \"Эта сборка только для Mac на Apple Silicon (M1 и новее). Обнаружено: $(uname -m)\" >&2",
            "    exit 1",
            "fi",
            "if [ \"$(sw_vers -productVersion | cut -d. -f1)\" -lt 13 ]; then",
            "    echo \"Нужна macOS 13 или новее. Установлена: $(sw_vers -productVersion)\" >&2",
            "    exit 1",
            "fi",
            "",
            "# Cleanly stop an older daemon and release pf before overwriting files.",
            "\(cliDst) disable 2>/dev/null || true",
            "\(cliDst) resume 2>/dev/null || true",
            "launchctl bootout system \(plistPath) 2>/dev/null || launchctl unload \(plistPath) 2>/dev/null || true",
            "pkill -x rubilnik-daemon 2>/dev/null || true",
            "sleep 1",
            "if [ -f \(shellQuote(PFController.tokenPath)) ]; then",
            "    /sbin/pfctl -X \"$(cat \(shellQuote(PFController.tokenPath)))\" 2>/dev/null || true",
            "fi",
            "rm -f \(sockPath) \(shellQuote(RubilnikSocketConfig.runningMarkerPath)) \(shellQuote(RubilnikSocketConfig.guardMarkerPath)) \(shellQuote(RubilnikSocketConfig.frozenStatePath)) \(shellQuote(PFController.tokenPath))",
            "",
            "mkdir -p \(supportDir)",
            "cp \(daemonSrc) \(daemonDst)",
            "chown root:wheel \(supportDir) \(daemonDst)",
            "chmod 755 \(supportDir) \(daemonDst)",
            "",
            "mkdir -p /usr/local/bin",
            "cp \(cliSrc) \(cliDst)",
            "chmod 755 \(cliDst)",
            "",
            "cat << 'RUBILNIK_PLIST_EOF' > \(plistPath)",
            launchdPlistContent,
            "RUBILNIK_PLIST_EOF",
            "chown root:wheel \(plistPath)",
            "chmod 644 \(plistPath)",
            "",
            "xattr -d com.apple.quarantine \(daemonDst) \(cliDst) 2>/dev/null || true",
            "launchctl enable system/com.pleaseforbes.rubilnik 2>/dev/null || true",
            "launchctl bootstrap system \(plistPath) 2>/dev/null || launchctl load -w \(plistPath)"
        ]

        if let appBundle = appBundleToCopy, !appBundle.isEmpty, appBundle != appInstallPath {
            let srcApp = shellQuote(appBundle)
            let dstApp = shellQuote(appInstallPath)
            let owner = shellQuote("\(consoleUser):staff")
            lines.append(contentsOf: [
                "",
                "rm -rf \(dstApp)",
                "cp -R \(srcApp) /Applications/",
                "chown -R \(owner) \(dstApp)",
                "xattr -dr com.apple.quarantine \(dstApp) 2>/dev/null || true"
            ])
        }

        lines.append(contentsOf: [
            "",
            "for _ in 1 2 3 4 5 6 7 8 9 10; do",
            "    [ -S \(sockPath) ] && exit 0",
            "    sleep 0.5",
            "done",
            "echo \"Демон не создал сокет \(RubilnikSocketConfig.standardSocketPath)\" >&2",
            "exit 1"
        ])
        return lines.joined(separator: "\n") + "\n"
    }

    public static func uninstallScript(removeAppBundle: Bool) -> String {
        let plistPath = shellQuote(RubilnikSocketConfig.launchdPlistPath)
        let supportDir = shellQuote(RubilnikSocketConfig.supportDirectory)
        let cliDst = shellQuote(cliInstallPath)
        let anchor = shellQuote(PFController.anchorName)
        let tokenPath = shellQuote(PFController.tokenPath)

        var lines: [String] = [
            "#!/usr/bin/env bash",
            "set -u",
            "\(cliDst) disable 2>/dev/null || true",
            "\(cliDst) resume 2>/dev/null || true",
            "launchctl bootout system \(plistPath) 2>/dev/null || launchctl unload -w \(plistPath) 2>/dev/null || true",
            "pkill -x rubilnik-daemon 2>/dev/null || true",
            "rm -f \(plistPath)",
            "/sbin/pfctl -a \(anchor) -F all 2>/dev/null || true",
            "if [ -f \(tokenPath) ]; then",
            "    /sbin/pfctl -X \"$(cat \(tokenPath))\" 2>/dev/null || true",
            "fi",
            "rm -rf \(supportDir)",
            "rm -f \(cliDst) /opt/homebrew/bin/rubilnik",
            "rm -f \(shellQuote(RubilnikSocketConfig.standardSocketPath)) \(shellQuote(RubilnikSocketConfig.frozenStatePath)) \(shellQuote(RubilnikSocketConfig.runningMarkerPath)) \(shellQuote(RubilnikSocketConfig.guardMarkerPath)) \(tokenPath)",
            "rm -f /var/log/rubilnik-daemon.log /var/log/rubilnik-daemon.err"
        ]
        if removeAppBundle {
            lines.append("rm -rf \(shellQuote(appInstallPath))")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Runs installation with native macOS Touch ID / administrator password prompt. Blocking: call off the main thread.
    public static func installFromCurrentBundle() -> PrivilegedInstallResult {
        guard let bins = bundledBinaries() else {
            return .failed("В бандле приложения не найдены rubilnik-daemon и rubilnik")
        }
        let bundlePath = Bundle.main.bundlePath
        let shouldCopyApp = bundlePath.hasSuffix(".app") && bundlePath.hasPrefix("/Volumes/")
        let script = installScript(
            daemonSource: bins.daemon,
            cliSource: bins.cli,
            appBundleToCopy: shouldCopyApp ? bundlePath : nil
        )
        switch runPrivileged(script: script) {
        case .succeeded:
            return .succeeded(copiedToApplications: shouldCopyApp)
        case .cancelled:
            return .cancelled
        case .failed(let msg):
            return .failed(msg)
        }
    }

    /// Removes the LaunchDaemon, rules, CLI, logs and (optionally) `/Applications/Rubilnik.app`. Blocking.
    public static func uninstall(removeAppBundle: Bool = true) -> PrivilegedInstallResult {
        runPrivileged(script: uninstallScript(removeAppBundle: removeAppBundle))
    }

    private static func runPrivileged(script: String) -> PrivilegedInstallResult {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("rubilnik-admin-\(UUID().uuidString).sh")
        do {
            try script.write(to: tempURL, atomically: true, encoding: .utf8)
            chmod(tempURL.path, 0o700)
        } catch {
            return .failed("Не удалось подготовить скрипт установки: \(error.localizedDescription)")
        }
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let shellCmd = "/bin/bash " + shellQuote(tempURL.path)
        let appleScript = "do shell script \"\(appleScriptEscape(shellCmd))\" with administrator privileges"
        guard let result = Shell.run("/usr/bin/osascript", ["-e", appleScript]) else {
            return .failed("Не удалось запустить диалог прав администратора")
        }
        if result.status == 0 {
            return .succeeded(copiedToApplications: false)
        }
        if result.err.contains("-128") {
            return .cancelled
        }
        let detail = result.err.trimmingCharacters(in: .whitespacesAndNewlines)
        return .failed(detail.isEmpty ? "Ошибка установки (код \(result.status))" : detail)
    }
}
