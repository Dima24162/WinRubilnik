#include "ProcessManager.hpp"
#include "Json.hpp"
#include "StringUtil.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <fstream>
#include <sstream>

namespace rubilnik {

namespace {

using NtSuspendResumeFn = LONG(NTAPI*)(HANDLE ProcessHandle);
using NtQuerySystemInfoFn = NTSTATUS(NTAPI*)(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);

NtSuspendResumeFn getNtSuspendProcess() {
    static auto fn = reinterpret_cast<NtSuspendResumeFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess"));
    return fn;
}

NtSuspendResumeFn getNtResumeProcess() {
    static auto fn = reinterpret_cast<NtSuspendResumeFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess"));
    return fn;
}

NtQuerySystemInfoFn getNtQuerySystemInformation() {
    static auto fn = reinterpret_cast<NtQuerySystemInfoFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    return fn;
}

bool suspendPid(int32_t pid) {
    auto fn = getNtSuspendProcess();
    if (!fn || pid <= 4) return false;
    HANDLE hProc = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, static_cast<DWORD>(pid));
    if (!hProc) return false;
    LONG status = fn(hProc);
    CloseHandle(hProc);
    return status >= 0;
}

bool resumePid(int32_t pid) {
    auto fn = getNtResumeProcess();
    if (!fn || pid <= 4) return false;
    HANDLE hProc = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, static_cast<DWORD>(pid));
    if (!hProc) return false;
    LONG status = fn(hProc);
    CloseHandle(hProc);
    return status >= 0;
}

std::string baseNameLower(const std::string& path) {
    std::string norm = replaceAll(path, "/", "\\");
    auto pos = norm.rfind('\\');
    std::string base = (pos == std::string::npos) ? norm : norm.substr(pos + 1);
    return toLower(base);
}

std::string baseNamePreserveCase(const std::string& path) {
    std::string norm = replaceAll(path, "/", "\\");
    auto pos = norm.rfind('\\');
    return (pos == std::string::npos) ? norm : norm.substr(pos + 1);
}

const std::set<std::string>& ownExecutables() {
    static const std::set<std::string> kOwn = {
        "winrubilnik-cli.exe", "winrubilnik-daemon.exe", "winrubilnik.exe", "winrubilnikapp.exe",
        "winrubilnik-cli", "winrubilnik-daemon", "winrubilnik", "winrubilnikapp",
        "rubilnik.exe", "rubilnik-daemon.exe", "rubilnikapp.exe",
        "rubilnik", "rubilnik-daemon", "rubilnikapp"
    };
    return kOwn;
}

const std::set<std::string>& nonPropagatedExecutables() {
    static const std::set<std::string> kNonProp = {
        "winrubilnik-cli.exe", "winrubilnik-daemon.exe", "winrubilnik.exe", "winrubilnikapp.exe",
        "winrubilnik-cli", "winrubilnik-daemon", "winrubilnik", "winrubilnikapp",
        "rubilnik.exe", "rubilnik-daemon.exe", "rubilnikapp.exe",
        "rubilnik", "rubilnik-daemon", "rubilnikapp",
        "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "zsh.exe", "fish.exe",
        "conhost.exe", "openconsole.exe", "windowsterminal.exe", "wt.exe", "wsl.exe",
        "sh", "bash", "zsh", "fish", "tcsh", "csh", "dash", "ksh", "ps", "tasklist.exe"
    };
    return kNonProp;
}

const std::set<std::string>& terminalHostExecutables() {
    static const std::set<std::string> kTerms = {
        "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "zsh.exe", "fish.exe",
        "conhost.exe", "openconsole.exe", "windowsterminal.exe", "wt.exe", "mintty.exe",
        "alacritty.exe", "wezterm-gui.exe", "hyper.exe", "wsl.exe"
    };
    return kTerms;
}

// Queries whether every thread of each process is in Suspended wait state (State=5, WaitReason=5).
std::set<int32_t> querySuspendedPIDs() {
    std::set<int32_t> result;
    auto fn = getNtQuerySystemInformation();
    if (!fn) return result;

    ULONG bufSize = 512 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    NTSTATUS status = 0;
    for (int attempt = 0; attempt < 4; ++attempt) {
        status = fn(SystemProcessInformation, buf.data(), bufSize, &retLen);
        if (status >= 0) break;
        bufSize = (retLen > bufSize) ? (retLen + 65536) : (bufSize * 2);
        buf.resize(bufSize);
    }
    if (status < 0) return result;

    size_t offset = 0;
    while (offset < buf.size()) {
        auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buf.data() + offset);
        int32_t pid = static_cast<int32_t>(reinterpret_cast<uintptr_t>(spi->UniqueProcessId));
        if (pid > 4 && spi->NumberOfThreads > 0) {
            auto* threads = reinterpret_cast<const SYSTEM_THREAD_INFORMATION*>(spi + 1);
            bool allSuspended = true;
            for (ULONG i = 0; i < spi->NumberOfThreads; ++i) {
                // ThreadState 5 = Waiting, WaitReason 5 = Suspended
                if (threads[i].ThreadState != 5 || threads[i].WaitReason != 5) {
                    allSuspended = false;
                    break;
                }
            }
            if (allSuspended) result.insert(pid);
        }
        if (spi->NextEntryOffset == 0) break;
        offset += spi->NextEntryOffset;
    }
    return result;
}

}  // namespace

ProcessManager& ProcessManager::shared() {
    static ProcessManager instance;
    return instance;
}

const std::vector<ProcessMatcher>& ProcessManager::matchers() {
    static const std::vector<ProcessMatcher> kMatchers = {
        ProcessMatcher{"Claude", {"claude", "claude.app", "anthropicclaude"}, {"claude.exe", "claude-desktop.exe", "claude"}},
        ProcessMatcher{"Cursor", {"cursor", "cursor.app"}, {"cursor.exe", "cursor-agent.exe", "cursor-server.exe", "cursor", "cursor-agent", "cursor-server"}},
        ProcessMatcher{"ChatGPT", {"chatgpt", "codex", "chatgpt.app", "codex.app", "openai.chatgpt"}, {"chatgpt.exe", "codex.exe", "chatgpt", "codex"}},
        ProcessMatcher{"Gemini", {"antigravity", "antigravity ide", "gemini", "antigravity.app", "antigravity ide.app", "gemini.app"}, {"gemini.exe", "agy.exe", "antigravity.exe", "gemini", "agy", "antigravity"}},
        ProcessMatcher{"Copilot", {"github copilot", "github copilot.app"}, {"copilot.exe", "copilot-language-server.exe", "copilot", "copilot-language-server"}},
        ProcessMatcher{"VSCode", {"microsoft vs code", "microsoft vs code insiders", "visual studio code.app", "visual studio code - insiders.app"}, {}},
        ProcessMatcher{"Other", {"perplexity", "perplexity.app"}, {"perplexity.exe", "aider.exe", "goose.exe", "aider", "goose"}}
    };
    return kMatchers;
}

std::optional<std::string> ProcessManager::categoryForExecutablePath(const std::string& path) {
    std::string norm = toLower(replaceAll(path, "/", "\\"));
    if (startsWith(norm, "c:\\windows\\")) return std::nullopt;

    auto components = split(norm, '\\', true);
    if (components.empty()) return std::nullopt;
    const std::string& base = components.back();

    if (ownExecutables().count(base)) return std::nullopt;
    if (nonPropagatedExecutables().count(base)) return std::nullopt;

    for (const auto& m : matchers()) {
        for (const auto& exe : m.executables) {
            if (base == exe) return m.category;
        }
        // Check parent/ancestor directory segments carefully to avoid matching arbitrary user folders
        // like C:\Users\me\claude-projects\build\server.exe.
        for (size_t i = 0; i + 1 < components.size(); ++i) {
            const std::string& dir = components[i];
            if (endsWith(dir, ".app")) {
                for (const auto& b : m.appDirs) {
                    if (dir == b) return m.category;
                }
            }
            if (m.category == "VSCode") {
                if (dir == "microsoft vs code" || dir == "microsoft vs code insiders") {
                    if (base == "code.exe" || base == "code - insiders.exe" || base == "code" || startsWith(base, "code helper")) {
                        return m.category;
                    }
                }
            } else if (m.category == "Claude") {
                if ((dir == "claude" || startsWith(dir, "anthropicclaude")) &&
                    (startsWith(base, "claude") || base == "electron.exe")) {
                    return m.category;
                }
            } else if (m.category == "Cursor") {
                if (dir == "cursor" && (startsWith(base, "cursor") || base == "electron.exe")) {
                    return m.category;
                }
            } else if (m.category == "ChatGPT") {
                if ((dir == "chatgpt" || dir == "codex" || startsWith(dir, "openai.chatgpt")) &&
                    (startsWith(base, "chatgpt") || startsWith(base, "codex") || base == "skycomputeruseservice.exe")) {
                    return m.category;
                }
            } else if (m.category == "Gemini") {
                if ((dir == "antigravity" || dir == "antigravity ide") &&
                    (startsWith(base, "antigravity") || base == "electron.exe" || startsWith(base, "language_server"))) {
                    return m.category;
                }
            } else if (m.category == "Other") {
                if (dir == "perplexity" && startsWith(base, "perplexity")) {
                    return m.category;
                }
            }
        }
    }
    return std::nullopt;
}

bool ProcessManager::isSubsystemConsole(const std::string& exePath) {
    std::wstring wpath = toWide(exePath);
    HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool ok = ReadFile(hFile, &dos, sizeof(dos), &read, nullptr) && read == sizeof(dos) && dos.e_magic == IMAGE_DOS_SIGNATURE;
    if (!ok) {
        CloseHandle(hFile);
        return false;
    }

    LARGE_INTEGER pos{};
    pos.QuadPart = dos.e_lfanew;
    if (!SetFilePointerEx(hFile, pos, nullptr, FILE_BEGIN)) {
        CloseHandle(hFile);
        return false;
    }

    DWORD sig = 0;
    IMAGE_FILE_HEADER fileHdr{};
    WORD magic = 0;
    ok = ReadFile(hFile, &sig, sizeof(sig), &read, nullptr) && read == sizeof(sig) && sig == IMAGE_NT_SIGNATURE
         && ReadFile(hFile, &fileHdr, sizeof(fileHdr), &read, nullptr) && read == sizeof(fileHdr)
         && ReadFile(hFile, &magic, sizeof(magic), &read, nullptr) && read == sizeof(magic);
    if (!ok) {
        CloseHandle(hFile);
        return false;
    }

    WORD subsystem = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        LARGE_INTEGER optPos{};
        optPos.QuadPart = dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
        SetFilePointerEx(hFile, optPos, nullptr, FILE_BEGIN);
        if (ReadFile(hFile, &opt, sizeof(opt), &read, nullptr) && read == sizeof(opt)) {
            subsystem = opt.Subsystem;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        LARGE_INTEGER optPos{};
        optPos.QuadPart = dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
        SetFilePointerEx(hFile, optPos, nullptr, FILE_BEGIN);
        if (ReadFile(hFile, &opt, sizeof(opt), &read, nullptr) && read == sizeof(opt)) {
            subsystem = opt.Subsystem;
        }
    }
    CloseHandle(hFile);
    return subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI;
}

std::map<int32_t, ProcessSnapshotEntry> ProcessManager::takeSnapshot() {
    std::map<int32_t, ProcessSnapshotEntry> all;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return all;

    auto suspended = querySuspendedPIDs();

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            int32_t pid = static_cast<int32_t>(pe.th32ProcessID);
            if (pid <= 4) continue;
            ProcessSnapshotEntry entry;
            entry.ppid = static_cast<int32_t>(pe.th32ParentProcessID);
            entry.isSuspended = suspended.count(pid) > 0;

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hProc) {
                wchar_t pathBuf[MAX_PATH * 4] = {};
                DWORD pathLen = _countof(pathBuf);
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen)) {
                    entry.exePath = toUtf8(std::wstring(pathBuf, pathLen));
                }
                CloseHandle(hProc);
            }
            if (entry.exePath.empty()) {
                entry.exePath = toUtf8(pe.szExeFile);
            }
            all[pid] = std::move(entry);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return all;
}

std::set<int32_t> ProcessManager::terminalPIDs(const std::map<int32_t, ProcessSnapshotEntry>& all) {
    std::set<int32_t> out;
    for (const auto& kv : all) {
        int32_t pid = kv.first;
        const auto& info = kv.second;
        if (!isSubsystemConsole(info.exePath)) continue;

        int32_t cursor = info.ppid;
        for (int hops = 0; hops < 16 && cursor > 4; ++hops) {
            auto it = all.find(cursor);
            if (it == all.end()) break;
            if (terminalHostExecutables().count(baseNameLower(it->second.exePath))) {
                out.insert(pid);
                break;
            }
            cursor = it->second.ppid;
        }
    }
    return out;
}

std::vector<ProcessInfoItem> ProcessManager::collectProtectedProcesses(
    const std::map<int32_t, ProcessSnapshotEntry>& all,
    const std::optional<std::set<std::string>>& categories,
    std::optional<int32_t> sparing,
    const std::set<int32_t>& frozenPIDs,
    int32_t currentPID) {
    if (currentPID == 0) currentPID = static_cast<int32_t>(GetCurrentProcessId());

    std::map<int32_t, std::string> collected;
    std::vector<int32_t> queue;
    for (const auto& kv : all) {
        auto cat = categoryForExecutablePath(kv.second.exePath);
        if (!cat) continue;
        if (categories && !categories->count(*cat)) continue;
        collected[kv.first] = *cat;
        queue.push_back(kv.first);
    }

    std::map<int32_t, std::vector<int32_t>> children;
    for (const auto& kv : all) {
        children[kv.second.ppid].push_back(kv.first);
    }

    for (size_t idx = 0; idx < queue.size(); ++idx) {
        int32_t current = queue[idx];
        auto itChildren = children.find(current);
        if (itChildren == children.end()) continue;
        for (int32_t child : itChildren->second) {
            if (collected.count(child)) continue;
            auto itChild = all.find(child);
            if (itChild == all.end()) continue;
            if (nonPropagatedExecutables().count(baseNameLower(itChild->second.exePath))) continue;
            collected[child] = collected[current];
            queue.push_back(child);
        }
    }

    std::set<int32_t> excluded = {0, 4, currentPID};
    if (auto it = children.find(currentPID); it != children.end()) {
        excluded.insert(it->second.begin(), it->second.end());
    }
    std::vector<int32_t> starts = {currentPID};
    if (sparing) starts.push_back(*sparing);
    for (int32_t start : starts) {
        int32_t cursor = start;
        for (int hops = 0; hops < 64 && cursor > 4; ++hops) {
            excluded.insert(cursor);
            auto it = all.find(cursor);
            cursor = (it != all.end()) ? it->second.ppid : 0;
        }
    }

    std::vector<ProcessInfoItem> out;
    for (const auto& kv : collected) {
        int32_t pid = kv.first;
        if (excluded.count(pid)) continue;
        auto it = all.find(pid);
        if (it == all.end()) continue;
        std::string base = baseNamePreserveCase(it->second.exePath);
        if (nonPropagatedExecutables().count(toLower(base))) continue;
        out.push_back(ProcessInfoItem{pid, it->second.ppid, base, frozenPIDs.count(pid) > 0, kv.second});
    }
    std::sort(out.begin(), out.end(), [](const ProcessInfoItem& a, const ProcessInfoItem& b) { return a.pid < b.pid; });
    return out;
}

std::vector<ProcessInfoItem> ProcessManager::scanProtectedProcesses(
    const std::optional<std::set<std::string>>& categories,
    std::optional<int32_t> sparing) {
    auto all = takeSnapshot();
    std::set<int32_t> frozen;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        frozen = currentlyFrozenPIDs_;
    }
    return collectProtectedProcesses(all, categories, sparing, frozen, static_cast<int32_t>(GetCurrentProcessId()));
}

int ProcessManager::adoptPersistence(const std::string& path) {
    std::lock_guard<std::mutex> lock(mtx_);
    persistencePath_ = path;
    int thawed = 0;
    std::ifstream ifs(toWide(path));
    if (ifs) {
        std::ostringstream ss;
        ss << ifs.rdbuf();
        if (auto parsed = json::parse(ss.str()); parsed && parsed->isArray()) {
            for (const auto& item : parsed->asArray()) {
                int32_t pid = static_cast<int32_t>(item.asInt(0));
                if (pid > 4 && resumePid(pid)) {
                    ++thawed;
                }
            }
        }
    }
    currentlyFrozenPIDs_.clear();
    persistLocked();
    return thawed;
}

void ProcessManager::persistLocked() {
    if (!persistencePath_) return;
    std::wstring wpath = toWide(*persistencePath_);
    if (currentlyFrozenPIDs_.empty()) {
        DeleteFileW(wpath.c_str());
        return;
    }
    json::Array arr;
    for (int32_t pid : currentlyFrozenPIDs_) arr.push_back(json::Value(pid));
    std::string payload = json::dump(json::Value(std::move(arr)));
    std::ofstream ofs(wpath, std::ios::binary | std::ios::trunc);
    if (ofs) {
        ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }
}

std::vector<int32_t> ProcessManager::freezeProcesses(const std::vector<int32_t>& pids) {
    auto all = takeSnapshot();
    auto inTerminal = terminalPIDs(all);
    std::vector<int32_t> targets;
    for (int32_t pid : pids) {
        if (!inTerminal.count(pid)) targets.push_back(pid);
    }
    return stop(targets);
}

std::vector<int32_t> ProcessManager::stop(const std::vector<int32_t>& pids) {
    std::lock_guard<std::mutex> lock(mtx_);
    int32_t self = static_cast<int32_t>(GetCurrentProcessId());
    std::vector<int32_t> frozen;
    for (int32_t pid : pids) {
        if (pid <= 4 || pid == self) continue;
        if (suspendPid(pid)) {
            currentlyFrozenPIDs_.insert(pid);
            frozen.push_back(pid);
        }
    }
    persistLocked();
    return frozen;
}

std::vector<int32_t> ProcessManager::resumeProcesses(const std::optional<std::vector<int32_t>>& pids) {
    std::lock_guard<std::mutex> lock(mtx_);
    std::vector<int32_t> toResume;
    if (pids) {
        toResume = *pids;
    } else {
        toResume.assign(currentlyFrozenPIDs_.begin(), currentlyFrozenPIDs_.end());
    }
    std::vector<int32_t> resumed;
    for (int32_t pid : toResume) {
        if (resumePid(pid)) resumed.push_back(pid);
        currentlyFrozenPIDs_.erase(pid);
    }
    persistLocked();
    return resumed;
}

std::vector<int32_t> ProcessManager::resumeAllStopped() {
    auto all = takeSnapshot();
    auto procs = collectProtectedProcesses(all, std::nullopt, std::nullopt, {}, static_cast<int32_t>(GetCurrentProcessId()));
    std::vector<int32_t> stopped;
    for (const auto& p : procs) {
        auto it = all.find(p.pid);
        if (it != all.end() && it->second.isSuspended) {
            stopped.push_back(p.pid);
        }
    }
    return resumeProcesses(stopped);
}

size_t ProcessManager::frozenCount() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return currentlyFrozenPIDs_.size();
}

std::vector<int32_t> ProcessManager::frozenPIDs() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return std::vector<int32_t>(currentlyFrozenPIDs_.begin(), currentlyFrozenPIDs_.end());
}

}  // namespace rubilnik
