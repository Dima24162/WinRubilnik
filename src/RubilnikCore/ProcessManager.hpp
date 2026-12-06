#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rubilnik {

struct ProcessInfoItem {
    int32_t pid = 0;
    int32_t ppid = 0;
    std::string name;
    bool isFrozen = false;
    std::string category = "AI";
};

struct ProcessMatcher {
    std::string category;
    std::vector<std::string> appDirs;
    std::vector<std::string> executables;
};

struct ProcessSnapshotEntry {
    int32_t ppid = 0;
    std::string exePath;
    bool isSuspended = false;
};

class ProcessManager {
public:
    static ProcessManager& shared();

    static const std::vector<ProcessMatcher>& matchers();
    static std::optional<std::string> categoryForExecutablePath(const std::string& path);
    static bool isSubsystemConsole(const std::string& exePath);

    static std::vector<ProcessInfoItem> collectProtectedProcesses(
        const std::map<int32_t, ProcessSnapshotEntry>& all,
        const std::optional<std::set<std::string>>& categories = std::nullopt,
        std::optional<int32_t> sparing = std::nullopt,
        const std::set<int32_t>& frozenPIDs = {},
        int32_t currentPID = 0);

    std::vector<ProcessInfoItem> scanProtectedProcesses(
        const std::optional<std::set<std::string>>& categories = std::nullopt,
        std::optional<int32_t> sparing = std::nullopt);

    int adoptPersistence(const std::string& path);
    std::vector<int32_t> freezeProcesses(const std::vector<int32_t>& pids);
    std::vector<int32_t> stop(const std::vector<int32_t>& pids);
    std::vector<int32_t> resumeProcesses(const std::optional<std::vector<int32_t>>& pids = std::nullopt);
    std::vector<int32_t> resumeAllStopped();

    size_t frozenCount() const;
    std::vector<int32_t> frozenPIDs() const;

    static std::map<int32_t, ProcessSnapshotEntry> takeSnapshot();
    static std::set<int32_t> terminalPIDs(const std::map<int32_t, ProcessSnapshotEntry>& all);

private:
    void persistLocked();

    mutable std::mutex mtx_;
    std::set<int32_t> currentlyFrozenPIDs_;
    std::optional<std::string> persistencePath_;
};

}  // namespace rubilnik
