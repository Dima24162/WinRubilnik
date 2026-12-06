#include "DaemonProtocol.hpp"
#include "StringUtil.hpp"
#include "TargetDomains.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <chrono>
#include <cmath>
#include <fstream>
#include <sstream>

namespace rubilnik {

RubilnikState::RubilnikState()
    : enabledServices(TargetDomains::defaultEnabledServices()) {}

json::Value RubilnikState::toJson() const {
    json::Object obj;
    obj["isGuardActive"] = isGuardActive;
    obj["isPaused"] = isPaused;
    obj["pauseRemainingSeconds"] = pauseRemainingSeconds;
    obj["currentInterface"] = currentInterface;
    obj["isVPN"] = isVPN;
    obj["tunnelMode"] = tunnelModeToString(tunnelMode);
    obj["isBreached"] = isBreached;

    json::Array fArr;
    for (int32_t pid : frozenPIDs) fArr.push_back(json::Value(pid));
    obj["frozenPIDs"] = std::move(fArr);

    json::Array pArr;
    for (const auto& p : protectedProcesses) {
        json::Object po;
        po["pid"] = p.pid;
        po["ppid"] = p.ppid;
        po["name"] = p.name;
        po["isFrozen"] = p.isFrozen;
        po["category"] = p.category;
        pArr.push_back(json::Value(std::move(po)));
    }
    obj["protectedProcesses"] = std::move(pArr);

    obj["preventedLeakCount"] = preventedLeakCount;
    obj["ruleCount"] = ruleCount;
    obj["attachMode"] = attachMode;
    obj["leakProbePassed"] = leakProbePassed ? json::Value(*leakProbePassed) : json::Value(nullptr);
    obj["lastBreachTimeMs"] = lastBreachTimeMs ? json::Value(*lastBreachTimeMs) : json::Value(nullptr);

    json::Array sArr;
    for (const auto& s : enabledServices) sArr.push_back(json::Value(s));
    obj["enabledServices"] = std::move(sArr);

    obj["autoFreeze"] = autoFreeze;
    obj["customVPNEndpoint"] = customVPNEndpoint ? json::Value(*customVPNEndpoint) : json::Value(nullptr);

    json::Array ipArr;
    for (const auto& ip : vpnEndpointIPs) ipArr.push_back(json::Value(ip));
    obj["vpnEndpointIPs"] = std::move(ipArr);

    obj["lastError"] = lastError ? json::Value(*lastError) : json::Value(nullptr);
    return json::Value(std::move(obj));
}

RubilnikState RubilnikState::fromJson(const json::Value& v) {
    RubilnikState s;
    if (!v.isObject()) return s;
    if (const auto* x = v.get("isGuardActive")) s.isGuardActive = x->asBool(false);
    if (const auto* x = v.get("isPaused")) s.isPaused = x->asBool(false);
    if (const auto* x = v.get("pauseRemainingSeconds")) s.pauseRemainingSeconds = static_cast<int>(x->asInt(0));
    if (const auto* x = v.get("currentInterface")) s.currentInterface = x->asString("unknown");
    if (const auto* x = v.get("isVPN")) s.isVPN = x->asBool(false);
    if (const auto* x = v.get("tunnelMode")) s.tunnelMode = tunnelModeFromString(x->asString("None"));
    if (const auto* x = v.get("isBreached")) s.isBreached = x->asBool(false);
    if (const auto* x = v.get("frozenPIDs"); x && x->isArray()) {
        for (const auto& item : x->asArray()) s.frozenPIDs.push_back(static_cast<int32_t>(item.asInt(0)));
    }
    if (const auto* x = v.get("protectedProcesses"); x && x->isArray()) {
        for (const auto& item : x->asArray()) {
            if (!item.isObject()) continue;
            ProcessInfoItem pi;
            if (const auto* f = item.get("pid")) pi.pid = static_cast<int32_t>(f->asInt(0));
            if (const auto* f = item.get("ppid")) pi.ppid = static_cast<int32_t>(f->asInt(0));
            if (const auto* f = item.get("name")) pi.name = f->asString();
            if (const auto* f = item.get("isFrozen")) pi.isFrozen = f->asBool(false);
            if (const auto* f = item.get("category")) pi.category = f->asString("AI");
            s.protectedProcesses.push_back(std::move(pi));
        }
    }
    if (const auto* x = v.get("preventedLeakCount")) s.preventedLeakCount = static_cast<int>(x->asInt(0));
    if (const auto* x = v.get("ruleCount")) s.ruleCount = static_cast<int>(x->asInt(0));
    if (const auto* x = v.get("attachMode")) s.attachMode = x->asString("none");
    if (const auto* x = v.get("leakProbePassed"); x && x->isBool()) s.leakProbePassed = x->asBool();
    if (const auto* x = v.get("lastBreachTimeMs"); x && x->isNumber()) s.lastBreachTimeMs = x->asInt();
    if (const auto* x = v.get("enabledServices"); x && x->isArray()) {
        s.enabledServices.clear();
        for (const auto& item : x->asArray()) s.enabledServices.push_back(item.asString());
    }
    if (const auto* x = v.get("autoFreeze")) s.autoFreeze = x->asBool(true);
    if (const auto* x = v.get("customVPNEndpoint"); x && x->isString()) s.customVPNEndpoint = x->asString();
    if (const auto* x = v.get("vpnEndpointIPs"); x && x->isArray()) {
        for (const auto& item : x->asArray()) s.vpnEndpointIPs.push_back(item.asString());
    }
    if (const auto* x = v.get("lastError"); x && x->isString()) s.lastError = x->asString();
    return s;
}

json::Value IPCCommand::toJson() const {
    json::Object obj;
    switch (kind) {
        case Kind::Ping: obj["cmd"] = "ping"; break;
        case Kind::Status: obj["cmd"] = "status"; break;
        case Kind::EnableGuard: obj["cmd"] = "enableGuard"; break;
        case Kind::DisableGuard: obj["cmd"] = "disableGuard"; break;
        case Kind::Pause:
            obj["cmd"] = "pause";
            obj["seconds"] = pauseSeconds;
            break;
        case Kind::Unpause: obj["cmd"] = "unpause"; break;
        case Kind::Freeze: obj["cmd"] = "freeze"; break;
        case Kind::Resume: obj["cmd"] = "resume"; break;
        case Kind::SelfTest: obj["cmd"] = "selfTest"; break;
        case Kind::ResetStats: obj["cmd"] = "resetStats"; break;
        case Kind::Configure:
            obj["cmd"] = "configure";
            if (services) {
                json::Array arr;
                for (const auto& s : *services) arr.push_back(json::Value(s));
                obj["services"] = std::move(arr);
            }
            if (autoFreeze) obj["autoFreeze"] = *autoFreeze;
            if (customVPNEndpoint) obj["customVPNEndpoint"] = *customVPNEndpoint;
            break;
    }
    return json::Value(std::move(obj));
}

std::optional<IPCCommand> IPCCommand::fromJson(const json::Value& v) {
    if (!v.isObject()) return std::nullopt;
    const auto* cmdVal = v.get("cmd");
    if (!cmdVal || !cmdVal->isString()) return std::nullopt;
    std::string name = cmdVal->asString();

    IPCCommand cmd;
    if (name == "ping") cmd.kind = Kind::Ping;
    else if (name == "status") cmd.kind = Kind::Status;
    else if (name == "enableGuard") cmd.kind = Kind::EnableGuard;
    else if (name == "disableGuard") cmd.kind = Kind::DisableGuard;
    else if (name == "pause") {
        cmd.kind = Kind::Pause;
        if (const auto* sec = v.get("seconds"); sec && sec->isNumber()) {
            cmd.pauseSeconds = static_cast<int>(sec->asInt(900));
        }
    } else if (name == "unpause") cmd.kind = Kind::Unpause;
    else if (name == "freeze") cmd.kind = Kind::Freeze;
    else if (name == "resume") cmd.kind = Kind::Resume;
    else if (name == "selfTest") cmd.kind = Kind::SelfTest;
    else if (name == "resetStats") cmd.kind = Kind::ResetStats;
    else if (name == "configure") {
        cmd.kind = Kind::Configure;
        if (const auto* sv = v.get("services"); sv && sv->isArray()) {
            std::vector<std::string> list;
            for (const auto& item : sv->asArray()) list.push_back(item.asString());
            cmd.services = std::move(list);
        }
        if (const auto* af = v.get("autoFreeze"); af && af->isBool()) {
            cmd.autoFreeze = af->asBool();
        }
        if (const auto* ep = v.get("customVPNEndpoint"); ep && ep->isString()) {
            cmd.customVPNEndpoint = ep->asString();
        }
    } else {
        return std::nullopt;
    }
    return cmd;
}

json::Value IPCResponse::toJson() const {
    json::Object obj;
    obj["success"] = success;
    obj["message"] = message;
    if (state) obj["state"] = state->toJson();
    else obj["state"] = nullptr;
    return json::Value(std::move(obj));
}

std::optional<IPCResponse> IPCResponse::fromJson(const json::Value& v) {
    if (!v.isObject()) return std::nullopt;
    const auto* okVal = v.get("success");
    const auto* msgVal = v.get("message");
    if (!okVal || !okVal->isBool() || !msgVal || !msgVal->isString()) return std::nullopt;
    IPCResponse resp;
    resp.success = okVal->asBool();
    resp.message = msgVal->asString();
    if (const auto* st = v.get("state"); st && st->isObject()) {
        resp.state = RubilnikState::fromJson(*st);
    }
    return resp;
}

namespace {

std::string envFolder(const wchar_t* name, const char* fallback) {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetEnvironmentVariableW(name, buf, _countof(buf));
    if (len > 0 && len < _countof(buf)) {
        return toUtf8(std::wstring(buf, len));
    }
    return fallback;
}

std::optional<IPCResponse> sendOnce(const IPCCommand& command, int timeoutSeconds) {
    DWORD waitMs = static_cast<DWORD>(std::max(500, std::min(timeoutSeconds * 1000, 10000)));
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 15; ++attempt) {
        hPipe = CreateFileW(RubilnikPaths::kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(RubilnikPaths::kPipeName, 300);
            continue;
        }
        if (err == ERROR_FILE_NOT_FOUND) {
            return std::nullopt;
        }
        return std::nullopt;
    }
    if (hPipe == INVALID_HANDLE_VALUE) return std::nullopt;

    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

    std::string payload = json::dump(command.toJson()) + "\n";
    DWORD written = 0;
    size_t totalWritten = 0;
    while (totalWritten < payload.size()) {
        if (!WriteFile(hPipe, payload.data() + totalWritten, static_cast<DWORD>(payload.size() - totalWritten), &written, nullptr)) {
            CloseHandle(hPipe);
            return std::nullopt;
        }
        totalWritten += written;
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
    std::string reply;
    char buf[16384];
    while (std::chrono::steady_clock::now() < deadline) {
        DWORD avail = 0;
        if (!PeekNamedPipe(hPipe, nullptr, 0, nullptr, &avail, nullptr)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) break;
            break;
        }
        if (avail == 0) {
            if (auto parsed = json::parse(reply); parsed) {
                CloseHandle(hPipe);
                return IPCResponse::fromJson(*parsed);
            }
            Sleep(20);
            (void)waitMs;
            continue;
        }
        DWORD readBytes = 0;
        if (!ReadFile(hPipe, buf, sizeof(buf), &readBytes, nullptr) || readBytes == 0) break;
        reply.append(buf, readBytes);
        if (auto pos = reply.find('\n'); pos != std::string::npos) {
            reply = reply.substr(0, pos);
            break;
        }
    }
    CloseHandle(hPipe);

    if (reply.empty()) return std::nullopt;
    auto parsed = json::parse(reply);
    if (!parsed) return std::nullopt;
    return IPCResponse::fromJson(*parsed);
}

}  // namespace

std::string RubilnikPaths::programDataDir() {
    return envFolder(L"ProgramData", "C:\\ProgramData") + "\\WinRubilnik";
}

std::string RubilnikPaths::programFilesDir() {
    return envFolder(L"ProgramFiles", "C:\\Program Files") + "\\WinRubilnik";
}

std::string RubilnikPaths::configPath() { return programDataDir() + "\\config.json"; }
std::string RubilnikPaths::logPath() { return programDataDir() + "\\winrubilnik-daemon.log"; }
std::string RubilnikPaths::frozenStatePath() { return programDataDir() + "\\winrubilnik.frozen"; }
std::string RubilnikPaths::pidMarkerPath() { return programDataDir() + "\\winrubilnik.pid"; }
std::string RubilnikPaths::guardMarkerPath() { return programDataDir() + "\\winrubilnik.guard"; }
std::string RubilnikPaths::daemonExePath() { return programFilesDir() + "\\winrubilnik-daemon.exe"; }
std::string RubilnikPaths::cliExePath() { return programFilesDir() + "\\winrubilnik-cli.exe"; }
std::string RubilnikPaths::appExePath() { return programFilesDir() + "\\WinRubilnik.exe"; }

int64_t RubilnikPaths::currentBootEpochSeconds() {
    using namespace std::chrono;
    int64_t nowSec = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    int64_t upSec = static_cast<int64_t>(GetTickCount64() / 1000ULL);
    return nowSec - upSec;
}

bool RubilnikPaths::isGuardMarkerValidForCurrentBoot() {
    std::ifstream ifs(toWide(guardMarkerPath()));
    if (!ifs) return false;
    int64_t storedBoot = 0;
    if (!(ifs >> storedBoot) || storedBoot <= 0) return false;
    return std::llabs(currentBootEpochSeconds() - storedBoot) < 15;
}

void RubilnikPaths::writeGuardMarker(bool on) {
    std::wstring wpath = toWide(guardMarkerPath());
    if (!on) {
        DeleteFileW(wpath.c_str());
        return;
    }
    CreateDirectoryW(toWide(programDataDir()).c_str(), nullptr);
    std::ofstream ofs(wpath, std::ios::trunc);
    if (ofs) {
        ofs << currentBootEpochSeconds() << "\n";
    }
}

bool RubilnikClient::isDaemonInstalled() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, RubilnikPaths::kServiceName, SERVICE_QUERY_STATUS);
    bool installed = (svc != nullptr);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return installed;
}

bool RubilnikClient::isDaemonAwake() {
    if (WaitNamedPipeW(RubilnikPaths::kPipeName, 50)) return true;
    if (GetLastError() == ERROR_PIPE_BUSY) return true;

    std::ifstream ifs(toWide(RubilnikPaths::pidMarkerPath()));
    if (!ifs) return false;
    DWORD pid = 0;
    if (!(ifs >> pid) || pid <= 4) return false;
    HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!hProc) return false;
    bool alive = (WaitForSingleObject(hProc, 0) == WAIT_TIMEOUT);
    CloseHandle(hProc);
    return alive;
}

bool RubilnikClient::hasLiveState() {
    return isDaemonAwake() || RubilnikPaths::isGuardMarkerValidForCurrentBoot();
}

bool RubilnikClient::ensureServiceStarted(int waitMs) {
    if (WaitNamedPipeW(RubilnikPaths::kPipeName, 50) || GetLastError() == ERROR_PIPE_BUSY) {
        return true;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, RubilnikPaths::kServiceName, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            StartServiceW(svc, 0, nullptr);
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    int elapsed = 0;
    while (elapsed < waitMs) {
        if (WaitNamedPipeW(RubilnikPaths::kPipeName, 100) || GetLastError() == ERROR_PIPE_BUSY) {
            return true;
        }
        Sleep(100);
        elapsed += 100;
    }
    return false;
}

std::optional<IPCResponse> RubilnikClient::send(const IPCCommand& command, int timeoutSeconds) {
    if (auto resp = sendOnce(command, timeoutSeconds)) return resp;
    if (isDaemonInstalled() && ensureServiceStarted(4000)) {
        if (auto resp = sendOnce(command, timeoutSeconds)) return resp;
    }
    Sleep(250);
    return sendOnce(command, timeoutSeconds);
}

}  // namespace rubilnik
