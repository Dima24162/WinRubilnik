#include "DaemonProtocol.hpp"
#include "Json.hpp"
#include "NetworkGuard.hpp"
#include "ProcessManager.hpp"
#include "StringUtil.hpp"
#include "TargetDomains.hpp"
#include "TunnelWatch.hpp"
#include "WfpController.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>

using namespace rubilnik;

namespace {

struct DaemonConfig {
    bool guardEnabled = false;
    std::vector<std::string> services = TargetDomains::defaultEnabledServices();
    bool autoFreeze = true;
    int preventedLeakCount = 0;
    std::optional<std::string> customVPNEndpoint;
    std::vector<std::string> customVPNIPs;

    static DaemonConfig load() {
        DaemonConfig cfg;
        std::ifstream ifs(toWide(RubilnikPaths::configPath()));
        if (!ifs) return cfg;
        std::ostringstream ss;
        ss << ifs.rdbuf();
        auto parsed = json::parse(ss.str());
        if (!parsed || !parsed->isObject()) return cfg;

        if (const auto* x = parsed->get("guardEnabled")) cfg.guardEnabled = x->asBool(false);
        if (const auto* x = parsed->get("services"); x && x->isArray()) {
            cfg.services.clear();
            for (const auto& item : x->asArray()) cfg.services.push_back(item.asString());
        }
        if (const auto* x = parsed->get("autoFreeze")) cfg.autoFreeze = x->asBool(true);
        if (const auto* x = parsed->get("preventedLeakCount")) cfg.preventedLeakCount = static_cast<int>(x->asInt(0));
        if (const auto* x = parsed->get("customVPNEndpoint"); x && x->isString()) {
            cfg.customVPNEndpoint = x->asString();
        }
        if (const auto* x = parsed->get("customVPNIPs"); x && x->isArray()) {
            for (const auto& item : x->asArray()) cfg.customVPNIPs.push_back(item.asString());
        }

        if (cfg.customVPNEndpoint) {
            auto host = TargetDomains::parseEndpointHost(*cfg.customVPNEndpoint);
            std::optional<std::string> safe;
            if (host && !TargetDomains::isProtectedAIHost(*host)) safe = *host;
            if (safe != cfg.customVPNEndpoint) {
                cfg.customVPNEndpoint = safe;
                cfg.customVPNIPs.clear();
                cfg.save();
            }
        }
        return cfg;
    }

    void save() const {
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(toWide(RubilnikPaths::programDataDir())), ec);

        json::Object obj;
        obj["guardEnabled"] = guardEnabled;
        json::Array sv;
        for (const auto& s : services) sv.push_back(json::Value(s));
        obj["services"] = std::move(sv);
        obj["autoFreeze"] = autoFreeze;
        obj["preventedLeakCount"] = preventedLeakCount;
        obj["customVPNEndpoint"] = customVPNEndpoint ? json::Value(*customVPNEndpoint) : json::Value(nullptr);
        json::Array ips;
        for (const auto& ip : customVPNIPs) ips.push_back(json::Value(ip));
        obj["customVPNIPs"] = std::move(ips);

        std::string text = json::dump(json::Value(std::move(obj)));
        std::ofstream ofs(toWide(RubilnikPaths::configPath()), std::ios::binary | std::ios::trunc);
        if (ofs) ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
};

std::mutex gLogMtx;
bool gConsoleMode = false;

void logMsg(const std::string& msg) {
    std::lock_guard<std::mutex> lock(gLogMtx);
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tmLocal{};
    localtime_s(&tmLocal, &tt);

    char timeBuf[32];
    std::strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%d %H:%M:%S", &tmLocal);
    std::string line = std::string(timeBuf) + " [WinRubilnikDaemon] " + msg + "\n";

    if (gConsoleMode) {
        std::cout << line << std::flush;
    }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(toWide(RubilnikPaths::programDataDir())), ec);
    std::ofstream ofs(toWide(RubilnikPaths::logPath()), std::ios::app);
    if (ofs) ofs << line;
}

bool isRunningElevated() {
    BOOL isElevated = FALSE;
    HANDLE hToken = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev{};
        DWORD size = 0;
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &size)) {
            isElevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }
    return isElevated != FALSE;
}

bool isClientAuthorizedForMutation(HANDLE hPipe) {
    if (!ImpersonateNamedPipeClient(hPipe)) return false;

    bool allowed = false;
    HANDLE hToken = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken)) {
        // 1. LocalSystem or Builtin Administrators
        PSID adminSid = nullptr;
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                     0, 0, 0, 0, 0, 0, &adminSid)) {
            BOOL isMember = FALSE;
            if (CheckTokenMembership(hToken, adminSid, &isMember) && isMember) {
                allowed = true;
            }
            FreeSid(adminSid);
        }
        if (!allowed) {
            PSID sysSid = nullptr;
            if (AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                                         0, 0, 0, 0, 0, 0, 0, &sysSid)) {
                BOOL isSys = FALSE;
                if (CheckTokenMembership(hToken, sysSid, &isSys) && isSys) {
                    allowed = true;
                }
                FreeSid(sysSid);
            }
        }

        // 2. Or user in the active console session
        if (!allowed) {
            DWORD tokenSession = 0xFFFFFFFF;
            DWORD len = 0;
            if (GetTokenInformation(hToken, TokenSessionId, &tokenSession, sizeof(tokenSession), &len)) {
                DWORD activeSession = WTSGetActiveConsoleSessionId();
                if (activeSession != 0xFFFFFFFF && tokenSession == activeSession) {
                    allowed = true;
                }
            }
        }
        CloseHandle(hToken);
    }

    RevertToSelf();
    return allowed;
}

class DaemonServer {
public:
    explicit DaemonServer(bool serviceMode) : serviceMode_(serviceMode) {
        stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }

    ~DaemonServer() {
        if (stopEvent_) CloseHandle(stopEvent_);
    }

    void requestStop() {
        stopRequested_.store(true);
        if (stopEvent_) SetEvent(stopEvent_);
    }

    void run() {
        if (!isRunningElevated()) {
            logMsg("Нужны права администратора/SYSTEM: WFP и заморозка процессов без них недоступны.");
            return;
        }

        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(toWide(RubilnikPaths::programDataDir())), ec);

        logMsg("Запуск (PID " + std::to_string(GetCurrentProcessId()) + ", " +
               (serviceMode_ ? "служба Windows" : "консольный режим") + ")");
        {
            std::ofstream pidFile(toWide(RubilnikPaths::pidMarkerPath()), std::ios::trunc);
            if (pidFile) pidFile << GetCurrentProcessId() << "\n";
        }

        int thawed = ProcessManager::shared().adoptPersistence(RubilnikPaths::frozenStatePath());
        if (thawed > 0) {
            logMsg("Разморожено " + std::to_string(thawed) + " процессов, оставшихся от прошлого запуска.");
        }

        config_ = DaemonConfig::load();
        bool resumeGuard = RubilnikPaths::isGuardMarkerValidForCurrentBoot();
        if (config_.guardEnabled != resumeGuard) {
            config_.guardEnabled = resumeGuard;
            config_.save();
        }

        {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.enabledServices = config_.services;
            state_.autoFreeze = config_.autoFreeze;
            state_.preventedLeakCount = config_.preventedLeakCount;
            state_.isGuardActive = config_.guardEnabled;
            state_.customVPNEndpoint = config_.customVPNEndpoint;
            state_.vpnEndpointIPs = config_.customVPNIPs;
            lastActivity_ = std::chrono::steady_clock::now();
        }

        if (config_.guardEnabled) {
            std::lock_guard<std::mutex> fwLock(fwMtx_);
            auto res = applyGuard();
            logMsg("Восстановление защиты после перезапуска службы: " + res.second);
        }

        std::thread monitorThread([this]() { monitorLoop(); });
        std::thread pipeThread([this]() { acceptLoop(); });

        WaitForSingleObject(stopEvent_, INFINITE);

        {
            std::lock_guard<std::mutex> fwLock(fwMtx_);
            teardownFirewall();
        }
        ProcessManager::shared().resumeProcesses();
        DeleteFileW(toWide(RubilnikPaths::pidMarkerPath()).c_str());
        RubilnikPaths::writeGuardMarker(false);

        if (pipeThread.joinable()) pipeThread.join();
        if (monitorThread.joinable()) monitorThread.join();
        logMsg("Служба остановлена.");
    }

private:
    static constexpr double kIdleExitSeconds = 15.0;

    bool serviceMode_ = false;
    std::atomic<bool> stopRequested_{false};
    HANDLE stopEvent_ = nullptr;

    mutable std::mutex mtx_;
    std::mutex fwMtx_;
    RubilnikState state_;
    DaemonConfig config_;
    TunnelWatch tunnelWatch_;
    std::optional<std::chrono::steady_clock::time_point> pauseDeadline_;
    std::chrono::steady_clock::time_point lastActivity_ = std::chrono::steady_clock::now();
    int activeClients_ = 0;
    int tick_ = 0;
    std::set<std::string> lastLoadedTargets_;

    static double uptimeSeconds() {
        return static_cast<double>(GetTickCount64()) / 1000.0;
    }

    static int64_t nowEpochMs() {
        using namespace std::chrono;
        return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    }

    RubilnikState snapshot() const {
        std::lock_guard<std::mutex> lock(mtx_);
        return state_;
    }

    std::set<std::string> resolveCustomEndpoint() {
        std::optional<std::string> host;
        std::vector<std::string> cached;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            host = config_.customVPNEndpoint;
            cached = config_.customVPNIPs;
        }
        if (!host || host->empty()) return {};

        auto resolved = TargetDomains::resolveEndpointIPs(*host).second;
        if (resolved.empty()) {
            return std::set<std::string>(cached.begin(), cached.end());
        }

        std::vector<std::string> sorted(resolved.begin(), resolved.end());
        {
            std::lock_guard<std::mutex> lock(mtx_);
            if (config_.customVPNIPs != sorted) {
                config_.customVPNIPs = sorted;
                config_.save();
            }
        }
        return resolved;
    }

    // Must be called with fwMtx_ held.
    std::pair<bool, std::string> applyGuard() {
        std::set<std::string> keys;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            keys.insert(config_.services.begin(), config_.services.end());
        }

        auto hostIPs = TargetDomains::resolveHostIPs(keys);
        auto targets = TargetDomains::staticCIDRs(keys);
        targets.insert(hostIPs.begin(), hostIPs.end());

        auto endpoints = NetworkGuard::shared().vpnEndpointHostRoutes();
        auto custom = resolveCustomEndpoint();
        endpoints.insert(custom.begin(), custom.end());

        std::set<std::string> filteredEndpoints;
        for (const auto& ep : endpoints) {
            if (TargetDomains::isNumericIP(ep) && !hostIPs.count(ep)) {
                filteredEndpoints.insert(ep);
            }
        }
        {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.vpnEndpointIPs.assign(filteredEndpoints.begin(), filteredEndpoints.end());
        }

        auto tunnelLuids = NetworkGuard::shared().activeTunnelLuids();
        std::string errMsg;
        if (!WfpController::shared().loadFilters(targets, filteredEndpoints, tunnelLuids, errMsg)) {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.lastError = errMsg;
            state_.ruleCount = 0;
            state_.attachMode = "none";
            return {false, errMsg};
        }
        lastLoadedTargets_ = targets;

        auto probeIP = TargetDomains::probeIPv4(hostIPs, keys);
        bool probeRan = false;
        std::vector<std::string> leaking;
        if (probeIP) {
            auto rep = NetworkGuard::shared().leakProbe(*probeIP);
            probeRan = !rep.blocked.empty() || !rep.leaking.empty();
            leaking = rep.leaking;
        }

        int ruleCount = static_cast<int>(WfpController::shared().checkActiveFilterCount());
        bool ok = leaking.empty() && ruleCount > 0;
        std::string msg = ok
            ? ("Защита включена: " + std::to_string(targets.size()) + " адресов и подсетей, " +
               std::to_string(ruleCount) + " фильтров WFP")
            : ("Правила загружены, но прямой трафик к ИИ НЕ блокируется (" + join(leaking, ", ") + ")");

        {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.ruleCount = ruleCount;
            state_.attachMode = (ruleCount > 0) ? "WFP" : "none";
            if (probeRan) state_.leakProbePassed = leaking.empty();
            else state_.leakProbePassed = std::nullopt;
            state_.lastError = ok ? std::nullopt : std::optional<std::string>(msg);
        }
        return {ok, msg};
    }

    // Must be called with fwMtx_ held.
    void teardownFirewall() {
        WfpController::shared().teardown();
        lastLoadedTargets_.clear();
        std::lock_guard<std::mutex> lock(mtx_);
        state_.ruleCount = 0;
        state_.attachMode = "none";
        state_.leakProbePassed = std::nullopt;
    }

    void refreshIdleSnapshot() {
        auto route = NetworkGuard::shared().checkRoute();
        std::set<std::string> keys;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            keys.insert(config_.services.begin(), config_.services.end());
        }
        auto procs = ProcessManager::shared().scanProtectedProcesses(keys);
        std::lock_guard<std::mutex> lock(mtx_);
        state_.currentInterface = route.interfaceName;
        state_.isVPN = route.isVPN;
        state_.tunnelMode = route.tunnelMode;
        state_.protectedProcesses = std::move(procs);
        state_.frozenPIDs = ProcessManager::shared().frozenPIDs();
    }

    void monitorLoop() {
        while (!stopRequested_.load()) {
            bool working = false;
            double idleFor = 0.0;
            bool busy = false;
            {
                std::lock_guard<std::mutex> lock(mtx_);
                working = state_.isGuardActive;
                idleFor = std::chrono::duration<double>(std::chrono::steady_clock::now() - lastActivity_).count();
                busy = activeClients_ > 0;
            }

            if (working) {
                monitorTick();
            } else if (serviceMode_ && !busy && idleFor > kIdleExitSeconds) {
                logMsg("Защита выключена, команд нет " + std::to_string(static_cast<int>(kIdleExitSeconds)) + " с. Служба завершает работу.");
                ProcessManager::shared().resumeProcesses();
                requestStop();
                break;
            }

            WaitForSingleObject(stopEvent_, 500);
        }
    }

    void monitorTick() {
        ++tick_;
        auto route = NetworkGuard::shared().checkRoute();

        std::set<std::string> services;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            services.insert(config_.services.begin(), config_.services.end());
        }

        if (tick_ % 4 == 1) {
            auto procs = ProcessManager::shared().scanProtectedProcesses(services);
            std::lock_guard<std::mutex> lock(mtx_);
            state_.protectedProcesses = std::move(procs);
        }

        enum class Action { None, Freeze, Resume, Unpause } action = Action::None;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.currentInterface = route.interfaceName;
            state_.isVPN = route.isVPN;
            state_.tunnelMode = route.tunnelMode;
            state_.frozenPIDs = ProcessManager::shared().frozenPIDs();

            auto now = std::chrono::steady_clock::now();
            if (state_.isPaused && pauseDeadline_) {
                double rem = std::chrono::duration<double>(*pauseDeadline_ - now).count();
                state_.pauseRemainingSeconds = (rem > 0.0) ? static_cast<int>(std::ceil(rem)) : 0;
                if (*pauseDeadline_ <= now) {
                    action = Action::Unpause;
                }
            }

            if (route.interfaceName != "unknown") {
                bool live = state_.isGuardActive && !state_.isPaused;
                auto ev = tunnelWatch_.update(route.isVPN, live, state_.isBreached, uptimeSeconds());
                if (ev == TunnelWatch::Event::Dropped) {
                    state_.isBreached = true;
                    state_.preventedLeakCount += 1;
                    state_.lastBreachTimeMs = nowEpochMs();
                    config_.preventedLeakCount = state_.preventedLeakCount;
                    config_.save();
                    action = config_.autoFreeze ? Action::Freeze : Action::None;
                    logMsg("🚨 Туннель упал, маршрут ушёл на " + route.interfaceName + ". Прямой трафик к ИИ закрыт WFP.");
                } else if (ev == TunnelWatch::Event::Restored) {
                    state_.isBreached = false;
                    action = Action::Resume;
                    logMsg("✅ Туннель восстановлен на " + route.interfaceName + ".");
                }
            }
        }

        switch (action) {
            case Action::Freeze: {
                auto procs = ProcessManager::shared().scanProtectedProcesses(services);
                std::vector<int32_t> pids;
                for (const auto& p : procs) pids.push_back(p.pid);
                auto frozen = ProcessManager::shared().freezeProcesses(pids);
                bool stillShouldFreeze = false;
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    stillShouldFreeze = state_.isGuardActive && !state_.isPaused && state_.isBreached && config_.autoFreeze;
                }
                if (!stillShouldFreeze) {
                    ProcessManager::shared().resumeProcesses();
                }
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs = ProcessManager::shared().frozenPIDs();
                }
                logMsg("❄️ Заморожено процессов: " + std::to_string(frozen.size()));
                break;
            }
            case Action::Resume: {
                auto resumed = ProcessManager::shared().resumeProcesses();
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs.clear();
                }
                if (!resumed.empty()) {
                    logMsg("▶️ Разморожено процессов: " + std::to_string(resumed.size()));
                }
                break;
            }
            case Action::Unpause:
                endPause();
                break;
            case Action::None:
                break;
        }

        bool live = false;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            live = state_.isGuardActive && !state_.isPaused;
        }
        if (!live) return;

        // Every 1 s: if VPN tunnel adapters changed (e.g. tunnel connected/reconnected), update WFP interface allowlist immediately.
        if (tick_ % 2 == 0) {
            auto curLuids = NetworkGuard::shared().activeTunnelLuids();
            std::sort(curLuids.begin(), curLuids.end());
            if (curLuids != WfpController::shared().lastAppliedTunnelLuids()) {
                std::lock_guard<std::mutex> fwLock(fwMtx_);
                bool stillLive = false;
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    stillLive = state_.isGuardActive && !state_.isPaused;
                }
                if (stillLive) {
                    logMsg("Изменился состав туннельных адаптеров (" + std::to_string(curLuids.size()) + "), обновляю фильтры WFP.");
                    applyGuard();
                }
            }
        }

        // Every 10 s: verify WFP filters are intact.
        if (tick_ % 20 == 0) {
            std::lock_guard<std::mutex> fwLock(fwMtx_);
            bool stillLive = false;
            {
                std::lock_guard<std::mutex> lock(mtx_);
                stillLive = state_.isGuardActive && !state_.isPaused;
            }
            if (stillLive) {
                size_t count = WfpController::shared().checkActiveFilterCount();
                if (count == 0 || !WfpController::shared().isFirewallServiceRunning()) {
                    logMsg("Фильтры WFP отсутствуют или служба BFE перезапускалась. Загружаю заново.");
                    applyGuard();
                } else {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.ruleCount = static_cast<int>(count);
                }
            }
        }

        // Every 60 s: re-resolve AI hostnames in case CDN IPs rotated.
        if (tick_ % 120 == 0) {
            std::lock_guard<std::mutex> fwLock(fwMtx_);
            bool stillLive = false;
            std::set<std::string> keys;
            {
                std::lock_guard<std::mutex> lock(mtx_);
                stillLive = state_.isGuardActive && !state_.isPaused;
                keys.insert(config_.services.begin(), config_.services.end());
            }
            if (stillLive) {
                auto hostIPs = TargetDomains::resolveHostIPs(keys);
                auto targets = TargetDomains::staticCIDRs(keys);
                targets.insert(hostIPs.begin(), hostIPs.end());
                if (!std::includes(lastLoadedTargets_.begin(), lastLoadedTargets_.end(), targets.begin(), targets.end())) {
                    logMsg("Обнаружены новые IP адреса ИИ-сервисов, обновляю фильтры WFP.");
                    applyGuard();
                }
            }
        }
    }

    void endPause() {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            state_.isPaused = false;
            state_.pauseRemainingSeconds = 0;
            pauseDeadline_.reset();
        }
        std::lock_guard<std::mutex> fwLock(fwMtx_);
        bool active = false;
        {
            std::lock_guard<std::mutex> lock(mtx_);
            active = state_.isGuardActive;
        }
        if (active) {
            auto res = applyGuard();
            logMsg("Пауза окончена: " + res.second);
        }
    }

    void acceptLoop() {
        PSECURITY_DESCRIPTOR sd = nullptr;
        // LocalSystem (GA), Administrators (GA), Authenticated Users (GRGW, no CREATE_PIPE_INSTANCE).
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)", SDDL_REVISION_1, &sd, nullptr)) {
            logMsg("Не удалось создать SecurityDescriptor для канала IPC.");
            requestStop();
            return;
        }

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;

        logMsg("IPC канал: \\\\.\\pipe\\PleaseForbesWinRubilnik");

        while (!stopRequested_.load()) {
            HANDLE hPipe = CreateNamedPipeW(
                RubilnikPaths::kPipeName,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                5000,
                &sa);

            if (hPipe == INVALID_HANDLE_VALUE) {
                Sleep(100);
                continue;
            }

            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            BOOL connected = ConnectNamedPipe(hPipe, &ov);
            if (!connected) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = {stopEvent_, ov.hEvent};
                    DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    if (w == WAIT_OBJECT_0 || stopRequested_.load()) {
                        CancelIo(hPipe);
                        CloseHandle(ov.hEvent);
                        CloseHandle(hPipe);
                        break;
                    }
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
                } else if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                }
            }
            CloseHandle(ov.hEvent);

            if (!connected) {
                CloseHandle(hPipe);
                continue;
            }

            std::thread([this, hPipe]() { handleClient(hPipe); }).detach();
        }

        LocalFree(sd);
    }

    void handleClient(HANDLE hPipe) {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            ++activeClients_;
        }

        std::string request;
        char buf[8192];
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        std::optional<IPCCommand> parsed;

        while (!parsed && request.size() < 65536 && std::chrono::steady_clock::now() < deadline) {
            DWORD avail = 0;
            if (!PeekNamedPipe(hPipe, nullptr, 0, nullptr, &avail, nullptr)) break;
            if (avail == 0) {
                Sleep(10);
                continue;
            }
            DWORD readBytes = 0;
            if (!ReadFile(hPipe, buf, sizeof(buf), &readBytes, nullptr) || readBytes == 0) break;
            request.append(buf, readBytes);
            if (auto nl = request.find('\n'); nl != std::string::npos) {
                request = request.substr(0, nl);
            }
            if (auto j = json::parse(request)) {
                parsed = IPCCommand::fromJson(*j);
            }
        }

        if (!request.empty()) {
            IPCResponse resp;
            if (!parsed) {
                resp = IPCResponse{false, "Некорректная команда", std::nullopt};
            } else if (!parsed->isReadOnly() && !isClientAuthorizedForMutation(hPipe)) {
                resp = IPCResponse{false, "Недостаточно прав для этой команды", std::nullopt};
            } else {
                ULONG clientPid = 0;
                GetNamedPipeClientProcessId(hPipe, &clientPid);
                if (!parsed->isReadOnly()) {
                    std::lock_guard<std::mutex> lock(mtx_);
                    lastActivity_ = std::chrono::steady_clock::now();
                }
                if (parsed->isReadOnly()) {
                    bool guardActive = false;
                    {
                        std::lock_guard<std::mutex> lock(mtx_);
                        guardActive = state_.isGuardActive;
                    }
                    if (!guardActive) refreshIdleSnapshot();
                }
                resp = processCommand(*parsed, clientPid > 4 ? std::optional<int32_t>(static_cast<int32_t>(clientPid)) : std::nullopt);
                if (!parsed->isReadOnly()) {
                    std::lock_guard<std::mutex> lock(mtx_);
                    lastActivity_ = std::chrono::steady_clock::now();
                }
            }

            std::string out = json::dump(resp.toJson()) + "\n";
            DWORD written = 0;
            size_t total = 0;
            while (total < out.size()) {
                if (!WriteFile(hPipe, out.data() + total, static_cast<DWORD>(out.size() - total), &written, nullptr)) break;
                total += written;
            }
            FlushFileBuffers(hPipe);
        }

        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);

        {
            std::lock_guard<std::mutex> lock(mtx_);
            --activeClients_;
        }
    }

    IPCResponse processCommand(const IPCCommand& cmd, std::optional<int32_t> peerPID) {
        switch (cmd.kind) {
            case IPCCommand::Kind::Ping:
                return IPCResponse{true, "pong", snapshot()};

            case IPCCommand::Kind::Status:
                return IPCResponse{true, "OK", snapshot()};

            case IPCCommand::Kind::EnableGuard: {
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    config_.guardEnabled = true;
                    config_.save();
                    RubilnikPaths::writeGuardMarker(true);
                    if (!state_.isGuardActive) tunnelWatch_.reset();
                    state_.isGuardActive = true;
                    state_.isPaused = false;
                    state_.pauseRemainingSeconds = 0;
                    pauseDeadline_.reset();
                }
                std::pair<bool, std::string> result;
                {
                    std::lock_guard<std::mutex> fwLock(fwMtx_);
                    result = applyGuard();
                }
                logMsg(result.second);
                refreshIdleSnapshot();
                return IPCResponse{result.first, result.second, snapshot()};
            }

            case IPCCommand::Kind::DisableGuard: {
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    config_.guardEnabled = false;
                    config_.save();
                    RubilnikPaths::writeGuardMarker(false);
                    state_.isGuardActive = false;
                    state_.isPaused = false;
                    state_.isBreached = false;
                    state_.pauseRemainingSeconds = 0;
                    state_.lastError.reset();
                    pauseDeadline_.reset();
                }
                {
                    std::lock_guard<std::mutex> fwLock(fwMtx_);
                    teardownFirewall();
                }
                ProcessManager::shared().resumeProcesses();
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs.clear();
                }
                logMsg("Защита выключена, фильтры WFP сняты.");
                return IPCResponse{true, "Защита выключена", snapshot()};
            }

            case IPCCommand::Kind::Pause: {
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    if (!state_.isGuardActive) {
                        return IPCResponse{false, "Защита не включена, ставить на паузу нечего", state_};
                    }
                    int duration = std::min(std::max(cmd.pauseSeconds, 10), 24 * 3600);
                    state_.isPaused = true;
                    state_.isBreached = false;
                    state_.pauseRemainingSeconds = duration;
                    pauseDeadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(duration);
                }
                {
                    std::lock_guard<std::mutex> fwLock(fwMtx_);
                    teardownFirewall();
                }
                ProcessManager::shared().resumeProcesses();
                int duration = 0;
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs.clear();
                    duration = state_.pauseRemainingSeconds;
                }
                logMsg("Пауза на " + std::to_string(duration) + " с: фильтры WFP сняты.");
                return IPCResponse{true, "Пауза на " + std::to_string(duration) + " с, фаервол снят", snapshot()};
            }

            case IPCCommand::Kind::Unpause: {
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    if (!state_.isPaused) {
                        return IPCResponse{true, "Пауза не активна", state_};
                    }
                    state_.isPaused = false;
                    state_.pauseRemainingSeconds = 0;
                    pauseDeadline_.reset();
                }
                std::pair<bool, std::string> result;
                {
                    std::lock_guard<std::mutex> fwLock(fwMtx_);
                    result = applyGuard();
                }
                return IPCResponse{result.first, result.second, snapshot()};
            }

            case IPCCommand::Kind::Freeze: {
                std::set<std::string> services;
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    services.insert(config_.services.begin(), config_.services.end());
                }
                auto procs = ProcessManager::shared().scanProtectedProcesses(services, peerPID);
                std::vector<int32_t> pids;
                for (const auto& p : procs) pids.push_back(p.pid);
                auto frozen = ProcessManager::shared().freezeProcesses(pids);
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs = ProcessManager::shared().frozenPIDs();
                }
                return IPCResponse{true, "Заморожено процессов: " + std::to_string(frozen.size()), snapshot()};
            }

            case IPCCommand::Kind::Resume: {
                auto resumed = ProcessManager::shared().resumeProcesses();
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs.clear();
                    state_.isBreached = false;
                }
                return IPCResponse{true, "Разморожено процессов: " + std::to_string(resumed.size()), snapshot()};
            }

            case IPCCommand::Kind::Configure: {
                std::optional<std::string> parsedEndpoint;
                if (cmd.customVPNEndpoint) {
                    std::string raw = trim(*cmd.customVPNEndpoint);
                    if (raw.empty()) {
                        parsedEndpoint = "";
                    } else if (auto host = TargetDomains::parseEndpointHost(raw)) {
                        if (TargetDomains::isProtectedAIHost(*host)) {
                            return IPCResponse{false, *host + " — адрес ИИ-сервиса, его нельзя добавить в белый список", snapshot()};
                        }
                        parsedEndpoint = *host;
                    } else {
                        return IPCResponse{false, "Не удалось распознать адрес VPN-сервера в этой строке", snapshot()};
                    }
                }

                bool needsReload = false;
                bool guardLive = false;
                std::set<std::string> servicesSet;
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    if (cmd.services) {
                        std::vector<std::string> valid;
                        for (const auto& k : TargetDomains::allServiceKeys()) {
                            if (std::find(cmd.services->begin(), cmd.services->end(), k) != cmd.services->end()) {
                                valid.push_back(k);
                            }
                        }
                        if (valid != config_.services) needsReload = true;
                        config_.services = valid;
                        state_.enabledServices = valid;
                    }
                    if (cmd.autoFreeze) {
                        config_.autoFreeze = *cmd.autoFreeze;
                        state_.autoFreeze = *cmd.autoFreeze;
                    }
                    if (parsedEndpoint) {
                        std::optional<std::string> val = parsedEndpoint->empty() ? std::nullopt : parsedEndpoint;
                        if (val != config_.customVPNEndpoint) {
                            needsReload = true;
                            config_.customVPNIPs.clear();
                        }
                        config_.customVPNEndpoint = val;
                        state_.customVPNEndpoint = val;
                    }
                    config_.save();
                    guardLive = state_.isGuardActive && !state_.isPaused;
                    servicesSet.insert(config_.services.begin(), config_.services.end());
                }

                if (cmd.autoFreeze == false) {
                    ProcessManager::shared().resumeProcesses();
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.frozenPIDs.clear();
                }

                auto procs = ProcessManager::shared().scanProtectedProcesses(servicesSet);
                {
                    std::lock_guard<std::mutex> lock(mtx_);
                    state_.protectedProcesses = std::move(procs);
                }

                std::string message = "Настройки сохранены";
                bool ok = true;
                if (needsReload && guardLive) {
                    std::pair<bool, std::string> res;
                    {
                        std::lock_guard<std::mutex> fwLock(fwMtx_);
                        res = applyGuard();
                    }
                    ok = res.first;
                    message = res.second;
                    if (ok && parsedEndpoint) {
                        std::vector<std::string> ips;
                        {
                            std::lock_guard<std::mutex> lock(mtx_);
                            ips = state_.vpnEndpointIPs;
                        }
                        if (parsedEndpoint->empty()) {
                            message = "Пользовательский VPN-сервер удалён. " + message;
                        } else if (ips.empty()) {
                            message = "Сервер " + *parsedEndpoint + " сохранён, но его адрес пока не резолвится. " + message;
                        } else {
                            message = "Сервер " + *parsedEndpoint + " в белом списке. " + message;
                        }
                    }
                } else if (parsedEndpoint) {
                    auto resolved = resolveCustomEndpoint();
                    std::vector<std::string> ips(resolved.begin(), resolved.end());
                    {
                        std::lock_guard<std::mutex> lock(mtx_);
                        state_.vpnEndpointIPs = ips;
                    }
                    if (!parsedEndpoint->empty()) {
                        message = ips.empty()
                            ? ("Сервер " + *parsedEndpoint + " сохранён, но его адрес пока не резолвится")
                            : ("Сервер " + *parsedEndpoint + " сохранён: " + join(ips, ", "));
                    } else {
                        message = "Пользовательский VPN-сервер удалён";
                    }
                }

                return IPCResponse{ok, message, snapshot()};
            }

            case IPCCommand::Kind::ResetStats: {
                std::lock_guard<std::mutex> lock(mtx_);
                config_.preventedLeakCount = 0;
                config_.save();
                state_.preventedLeakCount = 0;
                state_.lastBreachTimeMs.reset();
                logMsg("Счётчик обрывов VPN сброшен.");
                return IPCResponse{true, "Счётчик обрывов VPN сброшен", state_};
            }

            case IPCCommand::Kind::SelfTest: {
                auto res = runSelfTest();
                return IPCResponse{res.first, res.second, snapshot()};
            }
        }
        return IPCResponse{false, "Неизвестная команда", snapshot()};
    }

    std::pair<bool, std::string> runSelfTest() {
        auto route = NetworkGuard::shared().checkRoute();
        auto cur = snapshot();
        std::vector<std::string> lines;
        lines.push_back("Маршрут к ИИ: " + route.interfaceName + " (режим: " + tunnelModeToString(route.tunnelMode) + ")");

        if (!cur.isGuardActive) {
            lines.push_back("⚠️ Защита выключена. Включите её: winrubilnik-cli enable");
            return {false, join(lines, "\n")};
        }
        if (cur.isPaused) {
            lines.push_back("⚠️ Защита на паузе ещё " + std::to_string(cur.pauseRemainingSeconds) + " с, фаервол снят.");
            return {false, join(lines, "\n")};
        }

        size_t ruleCount = 0;
        bool bfeRunning = false;
        {
            std::lock_guard<std::mutex> fwLock(fwMtx_);
            ruleCount = WfpController::shared().checkActiveFilterCount();
            bfeRunning = WfpController::shared().isFirewallServiceRunning();
        }
        lines.push_back(std::string("WFP (BFE): ") + (bfeRunning ? "включён" : "ВЫКЛЮЧЕН") +
                        ", фильтров: " + std::to_string(ruleCount) + ", режим: " + cur.attachMode);

        bool passed = bfeRunning && ruleCount > 0 && cur.attachMode != "none";
        std::set<std::string> enabledSet(cur.enabledServices.begin(), cur.enabledServices.end());
        if (auto probeIP = TargetDomains::probeIPv4(enabledSet)) {
            auto rep = NetworkGuard::shared().leakProbe(*probeIP);
            if (!rep.leaking.empty()) {
                lines.push_back("❌ Зонд: прямое соединение с " + *probeIP + " через " + join(rep.leaking, ", ") + " ПРОШЛО. Утечка возможна.");
                passed = false;
            } else if (!rep.blocked.empty()) {
                lines.push_back("✓ Зонд: прямое соединение с " + *probeIP + " через " + join(rep.blocked, ", ") + " отклонено.");
            } else if (!rep.untested.empty()) {
                lines.push_back("❌ Зонд: не удалось выполнить проверку через " + join(rep.untested, ", ") + ". Результат неизвестен.");
                passed = false;
            } else {
                lines.push_back("Зонд: нет активных физических интерфейсов, проверять нечем.");
            }
            bool ran = !rep.leaking.empty() || !rep.blocked.empty();
            std::lock_guard<std::mutex> lock(mtx_);
            if (ran) state_.leakProbePassed = rep.leaking.empty();
            else state_.leakProbePassed.reset();
        } else {
            lines.push_back("Зонд: не удалось получить адрес для проверки.");
        }

        if (route.tunnelMode == TunnelMode::SystemProxy) {
            lines.push_back("ℹ️ VPN работает как System Proxy без TUN-адаптера. Прямой трафик к ИИ блокируется, но авто-заморозка не сработает: включите режим TUN в VPN-клиенте.");
        } else if (!route.isVPN) {
            lines.push_back("ℹ️ Туннель не поднят: ИИ-сервисы сейчас недоступны совсем, это штатное поведение.");
        }
        lines.push_back("Защищаемых процессов: " + std::to_string(cur.protectedProcesses.size()));
        return {passed, join(lines, "\n")};
    }
};

SERVICE_STATUS_HANDLE gStatusHandle = nullptr;
SERVICE_STATUS gServiceStatus{};
DaemonServer* gServer = nullptr;

void setServiceState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    if (!gStatusHandle) return;
    gServiceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gServiceStatus.dwCurrentState = state;
    gServiceStatus.dwWin32ExitCode = exitCode;
    gServiceStatus.dwWaitHint = waitHint;
    gServiceStatus.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    SetServiceStatus(gStatusHandle, &gServiceStatus);
}

DWORD WINAPI serviceCtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            setServiceState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            if (gServer) gServer->requestStop();
            return NO_ERROR;
        default:
            return NO_ERROR;
    }
}

void WINAPI serviceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerExW(RubilnikPaths::kServiceName, serviceCtrlHandler, nullptr);
    if (!gStatusHandle) return;
    setServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);

    DaemonServer server(true);
    gServer = &server;
    setServiceState(SERVICE_RUNNING);
    server.run();
    gServer = nullptr;
    setServiceState(SERVICE_STOPPED);
}

BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        if (gServer) gServer->requestStop();
        return TRUE;
    }
    return FALSE;
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);

    bool consoleFlag = false;
    for (int i = 1; i < argc; ++i) {
        if (std::wstring(argv[i]) == L"--console") {
            consoleFlag = true;
        }
    }

    if (consoleFlag) {
        gConsoleMode = true;
        DaemonServer server(false);
        gServer = &server;
        SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
        server.run();
        gServer = nullptr;
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(RubilnikPaths::kServiceName), serviceMain},
        {nullptr, nullptr}
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // Fallback hint when someone runs rubilnik-daemon.exe directly in a terminal.
        std::cerr << "Запуск напрямую: winrubilnik-daemon.exe --console (от имени администратора)\n";
        return 1;
    }
    return 0;
}
