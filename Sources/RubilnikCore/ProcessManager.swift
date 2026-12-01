import Foundation
import Darwin

public struct ProcessInfoItem: Codable, Identifiable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let ppid: Int32
    public let name: String
    public var isFrozen: Bool
    public let category: String

    public init(pid: Int32, ppid: Int32, name: String, isFrozen: Bool = false, category: String = "AI") {
        self.pid = pid
        self.ppid = ppid
        self.name = name
        self.isFrozen = isFrozen
        self.category = category
    }
}

/// How one AI ecosystem's processes are recognised. Matching is exact on purpose:
/// a substring test on the path also catches system services such as CursorUIViewService.
public struct ProcessMatcher: Sendable {
    public let category: String
    /// Lower-cased app bundle directory names, e.g. "claude.app".
    public let bundles: [String]
    /// Lower-cased executable names that must match the whole file name.
    public let executables: [String]
}

public final class ProcessManager: @unchecked Sendable {
    public static let shared = ProcessManager()

    /// Categories use the same keys as `TargetDomains.services`.
    public static let matchers: [ProcessMatcher] = [
        ProcessMatcher(category: "Claude", bundles: ["claude.app"], executables: ["claude"]),
        ProcessMatcher(category: "Cursor", bundles: ["cursor.app"], executables: ["cursor", "cursor-agent", "cursor-server"]),
        ProcessMatcher(category: "ChatGPT", bundles: ["chatgpt.app", "codex.app"], executables: ["chatgpt", "codex"]),
        ProcessMatcher(category: "Gemini", bundles: ["gemini.app", "antigravity.app", "antigravity ide.app"], executables: ["gemini", "agy", "antigravity"]),
        ProcessMatcher(category: "Copilot", bundles: ["github copilot.app", "github copilot for xcode.app"], executables: ["copilot", "copilot-language-server"]),
        // By bundle only: the executable is called "Code" or "Electron", too generic to match by name.
        ProcessMatcher(category: "VSCode", bundles: ["visual studio code.app", "visual studio code - insiders.app"], executables: []),
        ProcessMatcher(category: "Other", bundles: ["perplexity.app"], executables: ["aider", "goose"])
    ]

    /// Our own binaries are never touched, whatever tree they run in.
    private static let ownExecutables: Set<String> = ["rubilnik", "rubilnik-daemon", "rubilnikapp"]

    /// Interactive shells and ps must not inherit an IDE's AI category or be frozen automatically:
    /// an integrated terminal tab inside Cursor/Antigravity belongs to the user, not the model client.
    private static let nonPropagatedExecutables: Set<String> = ownExecutables.union([
        "sh", "bash", "zsh", "fish", "tcsh", "csh", "dash", "ksh", "ps"
    ])

    private var currentlyFrozenPIDs = Set<Int32>()
    private let lock = NSLock()
    /// When set, the frozen set is mirrored to this file so a restarted daemon can thaw what it left behind.
    private var persistencePath: String?

    public init() {}

    // MARK: Matching

    /// Category for an executable path as printed by `ps -o comm`, or nil when it is not a target.
    public static func category(forExecutablePath path: String) -> String? {
        let components = path.lowercased().split(separator: "/").map(String.init)
        guard let base = components.last else { return nil }
        if ownExecutables.contains(base) { return nil }
        for matcher in matchers {
            if matcher.executables.contains(base) { return matcher.category }
            if components.dropLast().contains(where: { matcher.bundles.contains($0) }) { return matcher.category }
        }
        return nil
    }

    // MARK: Scanning

    private func snapshot() -> [Int32: (ppid: Int32, comm: String, stat: String)] {
        guard let result = Shell.run("/bin/ps", ["-axo", "pid=,ppid=,stat=,comm="]) else { return [:] }

        var all: [Int32: (ppid: Int32, comm: String, stat: String)] = [:]
        for line in result.out.components(separatedBy: "\n") {
            let parts = line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true)
            guard parts.count == 4, let pid = Int32(parts[0]), let ppid = Int32(parts[1]) else { continue }
            all[pid] = (ppid, String(parts[3]).trimmingCharacters(in: .whitespaces), String(parts[2]))
        }
        return all
    }

    /// Target processes and their non-shell descendants.
    /// - `categories`: restrict to these service keys (nil = all).
    /// - `sparing`: a pid whose whole ancestor chain is left out, so a caller running inside a
    ///   protected app (e.g. `rubilnik freeze` typed in an agent's terminal) does not freeze itself.
    public func scanProtectedProcesses(categories: Set<String>? = nil, sparing: Int32? = nil) -> [ProcessInfoItem] {
        let all = snapshot()
        lock.lock()
        let frozen = currentlyFrozenPIDs
        lock.unlock()
        return Self.collectProtectedProcesses(
            from: all,
            categories: categories,
            sparing: sparing,
            frozenPIDs: frozen,
            currentPID: getpid()
        )
    }

    static func collectProtectedProcesses(
        from all: [Int32: (ppid: Int32, comm: String, stat: String)],
        categories: Set<String>? = nil,
        sparing: Int32? = nil,
        frozenPIDs: Set<Int32> = [],
        currentPID: Int32 = getpid()
    ) -> [ProcessInfoItem] {
        var collected: [Int32: String] = [:]
        var queue: [Int32] = []
        for (pid, info) in all {
            guard let cat = category(forExecutablePath: info.comm) else { continue }
            if let categories, !categories.contains(cat) { continue }
            collected[pid] = cat
            queue.append(pid)
        }

        var children: [Int32: [Int32]] = [:]
        for (pid, info) in all { children[info.ppid, default: []].append(pid) }

        var index = 0
        while index < queue.count {
            let current = queue[index]
            index += 1
            for child in children[current] ?? [] where collected[child] == nil {
                guard let childInfo = all[child] else { continue }
                let childBase = (childInfo.comm as NSString).lastPathComponent.lowercased()
                if nonPropagatedExecutables.contains(childBase) { continue }
                collected[child] = collected[current]
                queue.append(child)
            }
        }

        // Never ourselves, never our direct children (e.g. ps), never launchd/kernel.
        var excluded: Set<Int32> = [0, 1, currentPID]
        excluded.formUnion(children[currentPID] ?? [])
        for start in [currentPID, sparing].compactMap({ $0 }) {
            var cursor = start
            var hops = 0
            while cursor > 1, hops < 64 {
                excluded.insert(cursor)
                cursor = all[cursor]?.ppid ?? 0
                hops += 1
            }
        }

        return collected.compactMap { pid, category -> ProcessInfoItem? in
            guard !excluded.contains(pid), let info = all[pid] else { return nil }
            let base = (info.comm as NSString).lastPathComponent
            if nonPropagatedExecutables.contains(base.lowercased()) { return nil }
            return ProcessInfoItem(pid: pid, ppid: info.ppid, name: base, isFrozen: frozenPIDs.contains(pid), category: category)
        }.sorted { $0.pid < $1.pid }
    }

    // MARK: Freeze / resume

    /// Enables on-disk tracking of frozen pids and thaws anything a previous instance left stopped.
    @discardableResult
    public func adoptPersistence(at path: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        persistencePath = path
        var thawed = 0
        if let data = FileManager.default.contents(atPath: path),
           let pids = try? JSONDecoder().decode([Int32].self, from: data) {
            for pid in pids where pid > 1 {
                if kill(pid, SIGCONT) == 0 { thawed += 1 }
            }
        }
        currentlyFrozenPIDs.removeAll()
        persistLocked()
        return thawed
    }

    private func persistLocked() {
        guard let path = persistencePath else { return }
        if currentlyFrozenPIDs.isEmpty {
            try? FileManager.default.removeItem(atPath: path)
        } else if let data = try? JSONEncoder().encode(Array(currentlyFrozenPIDs)) {
            try? data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }
    }

    /// Processes attached to a terminal, or nil when the list could not be read.
    static func terminalPIDs() -> Set<Int32>? {
        guard let result = Shell.run("/bin/ps", ["-axo", "pid=,tty="]), result.status == 0 else { return nil }
        var out = Set<Int32>()
        for line in result.out.components(separatedBy: "\n") {
            let cols = line.split(separator: " ")
            if cols.count == 2, let pid = Int32(cols[0]), cols[1] != "??" { out.insert(pid) }
        }
        return out
    }

    /// Sends SIGSTOP to the given processes, except those running in a terminal (Claude Code, Codex CLI…):
    /// the shell sees the stop, takes the terminal back, and after SIGCONT the program can no longer
    /// read its input. The firewall blocks their traffic just the same.
    @discardableResult
    public func freezeProcesses(_ pids: [Int32]) -> [Int32] {
        guard let inTerminal = Self.terminalPIDs() else { return [] }
        return stop(pids.filter { !inTerminal.contains($0) })
    }

    func stop(_ pids: [Int32]) -> [Int32] {
        lock.lock()
        defer { lock.unlock() }
        var frozen: [Int32] = []
        for pid in pids where pid > 1 && pid != getpid() {
            if kill(pid, SIGSTOP) == 0 {
                currentlyFrozenPIDs.insert(pid)
                frozen.append(pid)
            }
        }
        persistLocked()
        return frozen
    }

    /// Sends SIGCONT. With nil, resumes everything this instance froze.
    @discardableResult
    public func resumeProcesses(_ pids: [Int32]? = nil) -> [Int32] {
        lock.lock()
        defer { lock.unlock() }
        let toResume = pids ?? Array(currentlyFrozenPIDs)
        var resumed: [Int32] = []
        for pid in toResume {
            if kill(pid, SIGCONT) == 0 { resumed.append(pid) }
            // A pid that no longer exists is dropped too, otherwise it would be tracked forever.
            currentlyFrozenPIDs.remove(pid)
        }
        persistLocked()
        return resumed
    }

    /// Rescue path for when no daemon is tracking anything: thaws every target process that is currently stopped.
    @discardableResult
    public func resumeAllStopped() -> [Int32] {
        let all = snapshot()
        let stopped = scanProtectedProcesses().map { $0.pid }.filter { all[$0]?.stat.hasPrefix("T") == true }
        return resumeProcesses(stopped)
    }

    public var frozenCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return currentlyFrozenPIDs.count
    }

    public var frozenPIDs: [Int32] {
        lock.lock()
        defer { lock.unlock() }
        return Array(currentlyFrozenPIDs).sorted()
    }
}
