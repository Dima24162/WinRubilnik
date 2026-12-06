#pragma once

#include "Json.hpp"
#include "NetworkGuard.hpp"
#include "ProcessManager.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace rubilnik {

struct RubilnikState {
    bool isGuardActive = false;
    bool isPaused = false;
    int pauseRemainingSeconds = 0;
    std::string currentInterface = "unknown";
    bool isVPN = false;
    TunnelMode tunnelMode = TunnelMode::None;
    bool isBreached = false;
    std::vector<int32_t> frozenPIDs;
    std::vector<ProcessInfoItem> protectedProcesses;
    int preventedLeakCount = 0;
    int ruleCount = 0;
    std::string attachMode = "none";  // "WFP" | "none"
    std::optional<bool> leakProbePassed;
    std::optional<int64_t> lastBreachTimeMs;
    std::vector<std::string> enabledServices;
    bool autoFreeze = true;
    std::optional<std::string> customVPNEndpoint;
    std::vector<std::string> vpnEndpointIPs;
    std::optional<std::string> lastError;

    RubilnikState();
    bool isFirewallLive() const {
        return isGuardActive && !isPaused && ruleCount > 0 && attachMode != "none";
    }

    json::Value toJson() const;
    static RubilnikState fromJson(const json::Value& v);
};

struct IPCCommand {
    enum class Kind {
        Ping,
        Status,
        EnableGuard,
        DisableGuard,
        Pause,
        Unpause,
        Freeze,
        Resume,
        SelfTest,
        ResetStats,
        Configure
    };

    Kind kind = Kind::Status;
    int pauseSeconds = 900;
    std::optional<std::vector<std::string>> services = std::nullopt;
    std::optional<bool> autoFreeze = std::nullopt;
    std::optional<std::string> customVPNEndpoint = std::nullopt;

    IPCCommand() = default;
    explicit IPCCommand(Kind k) : kind(k) {}

    bool isReadOnly() const {
        return kind == Kind::Ping || kind == Kind::Status;
    }

    json::Value toJson() const;
    static std::optional<IPCCommand> fromJson(const json::Value& v);
};

struct IPCResponse {
    bool success = false;
    std::string message;
    std::optional<RubilnikState> state;

    json::Value toJson() const;
    static std::optional<IPCResponse> fromJson(const json::Value& v);
};

struct RubilnikPaths {
    static constexpr const wchar_t* kServiceName = L"WinRubilnikService";
    static constexpr const wchar_t* kPipeName = L"\\\\.\\pipe\\PleaseForbesWinRubilnik";

    static std::string programDataDir();
    static std::string programFilesDir();
    static std::string configPath();
    static std::string logPath();
    static std::string frozenStatePath();
    static std::string pidMarkerPath();
    static std::string guardMarkerPath();
    static std::string daemonExePath();
    static std::string cliExePath();
    static std::string appExePath();

    static int64_t currentBootEpochSeconds();
    static bool isGuardMarkerValidForCurrentBoot();
    static void writeGuardMarker(bool on);
};

class RubilnikClient {
public:
    static std::optional<IPCResponse> send(const IPCCommand& command, int timeoutSeconds = 30);
    static bool isDaemonInstalled();
    static bool isDaemonAwake();
    static bool hasLiveState();
    static bool ensureServiceStarted(int waitMs = 4000);
};

}  // namespace rubilnik
