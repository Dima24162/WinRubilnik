#include "SystemInstaller.hpp"
#include "DaemonProtocol.hpp"
#include "ProcessManager.hpp"
#include "StringUtil.hpp"
#include "WfpController.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>

#include <filesystem>
#include <vector>

namespace rubilnik {

namespace {

std::string formatError(DWORD code) {
    wchar_t* msg = nullptr;
    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::string out;
    if (len > 0 && msg) {
        out = trim(toUtf8(std::wstring(msg, len)));
        LocalFree(msg);
    }
    return out.empty() ? ("код " + std::to_string(code)) : out;
}

bool grantAuthenticatedUsersStartAccess(SC_HANDLE svc) {
    // Allow Authenticated Users to query status and start the demand-start service without UAC,
    // while keeping STOP/CHANGE_CONFIG/DELETE restricted to SYSTEM and Administrators.
    PSECURITY_DESCRIPTOR existingSD = nullptr;
    DWORD needed = 0;
    QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, nullptr, 0, &needed);
    if (needed == 0) return false;

    std::vector<uint8_t> sdBuf(needed);
    existingSD = reinterpret_cast<PSECURITY_DESCRIPTOR>(sdBuf.data());
    if (!QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, existingSD, needed, &needed)) {
        return false;
    }

    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    PACL oldDacl = nullptr;
    if (!GetSecurityDescriptorDacl(existingSD, &daclPresent, &oldDacl, &daclDefaulted)) {
        return false;
    }

    PSID authUsersSid = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-5-11", &authUsersSid)) return false;

    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START | SERVICE_INTERROGATE;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(authUsersSid);

    PACL newDacl = nullptr;
    DWORD rc = SetEntriesInAclW(1, &ea, oldDacl, &newDacl);
    LocalFree(authUsersSid);
    if (rc != ERROR_SUCCESS || !newDacl) return false;

    SECURITY_DESCRIPTOR newSD{};
    InitializeSecurityDescriptor(&newSD, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&newSD, TRUE, newDacl, FALSE);

    BOOL ok = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, &newSD);
    LocalFree(newDacl);
    return ok != FALSE;
}

void updateMachinePath(const std::wstring& dir, bool add) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                      0, KEY_READ | KEY_WRITE, &hKey) != ERROR_SUCCESS) {
        return;
    }

    DWORD type = 0;
    DWORD size = 0;
    RegQueryValueExW(hKey, L"Path", nullptr, &type, nullptr, &size);
    std::wstring current;
    if (size > 0) {
        std::vector<wchar_t> buf(size / sizeof(wchar_t) + 2, L'\0');
        if (RegQueryValueExW(hKey, L"Path", nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) == ERROR_SUCCESS) {
            current = buf.data();
        }
    }

    std::string dirLower = toLower(toUtf8(dir));
    auto parts = split(toUtf8(current), ';', true);
    std::vector<std::string> filtered;
    bool found = false;
    for (const auto& p : parts) {
        std::string trimmed = trim(p);
        if (trimmed.empty()) continue;
        if (toLower(trimmed) == dirLower) {
            found = true;
            if (!add) continue;
        }
        filtered.push_back(trimmed);
    }

    bool changed = false;
    if (add && !found) {
        filtered.push_back(toUtf8(dir));
        changed = true;
    } else if (!add && found) {
        changed = true;
    }

    if (changed) {
        std::wstring updated = toWide(join(filtered, ";"));
        RegSetValueExW(hKey, L"Path", 0, REG_EXPAND_SZ,
                       reinterpret_cast<const BYTE*>(updated.c_str()),
                       static_cast<DWORD>((updated.size() + 1) * sizeof(wchar_t)));
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                            SMTO_ABORTIFHUNG, 1000, nullptr);
    }
    RegCloseKey(hKey);
}

void stopAndWaitForService(SC_HANDLE svc) {
    SERVICE_STATUS status{};
    ControlService(svc, SERVICE_CONTROL_STOP, &status);
    for (int i = 0; i < 30; ++i) {
        SERVICE_STATUS cur{};
        if (!QueryServiceStatus(svc, &cur) || cur.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(200);
    }
}

void killProcessByName(const wchar_t* exeName) {
    auto snap = ProcessManager::takeSnapshot();
    std::string target = toLower(toUtf8(exeName));
    for (const auto& kv : snap) {
        std::string path = toLower(kv.second.exePath);
        auto pos = path.rfind('\\');
        std::string base = (pos == std::string::npos) ? path : path.substr(pos + 1);
        if (base == target && kv.first != static_cast<int32_t>(GetCurrentProcessId())) {
            HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, static_cast<DWORD>(kv.first));
            if (hProc) {
                TerminateProcess(hProc, 0);
                CloseHandle(hProc);
            }
        }
    }
}

std::string envFolderFallbackLegacyProgramFiles() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetEnvironmentVariableW(L"ProgramFiles", buf, _countof(buf));
    if (len > 0 && len < _countof(buf)) {
        return toUtf8(std::wstring(buf, len)) + "\\Rubilnik";
    }
    return "C:\\Program Files\\Rubilnik";
}

}  // namespace

InstallResult SystemInstaller::installFromDirectory(const std::string& sourceDir) {
    namespace fs = std::filesystem;
    std::wstring srcDirW = toWide(sourceDir);
    fs::path src(srcDirW);
    fs::path srcDaemon = src / L"winrubilnik-daemon.exe";
    fs::path srcCli = src / L"winrubilnik-cli.exe";
    fs::path srcApp = src / L"WinRubilnik.exe";

    if (!fs::exists(srcDaemon) || !fs::exists(srcCli)) {
        return {InstallResult::Status::Failed, false, "В папке не найдены winrubilnik-daemon.exe и winrubilnik-cli.exe"};
    }

    // Stop previous service cleanly if installed.
    if (RubilnikClient::isDaemonAwake()) {
        RubilnikClient::send(IPCCommand(IPCCommand::Kind::DisableGuard), 5);
        RubilnikClient::send(IPCCommand(IPCCommand::Kind::Resume), 5);
    }

    fs::path legacyPfDir(toWide(envFolderFallbackLegacyProgramFiles()));
    if (fs::exists(legacyPfDir / L"rubilnik.exe")) {
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
        std::wstring legacyCli = (legacyPfDir / L"rubilnik.exe").wstring();
        sei.lpFile = legacyCli.c_str();
        sei.lpParameters = L"disable";
        sei.nShow = SW_HIDE;
        if (ShellExecuteExW(&sei) && sei.hProcess) {
            WaitForSingleObject(sei.hProcess, 4000);
            CloseHandle(sei.hProcess);
        }
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        DWORD err = GetLastError();
        return {InstallResult::Status::Failed, false, "Нужны права администратора для установки службы: " + formatError(err)};
    }

    for (const wchar_t* svcName : {RubilnikPaths::kServiceName, L"RubilnikService"}) {
        if (SC_HANDLE oldSvc = OpenServiceW(scm, svcName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)) {
            stopAndWaitForService(oldSvc);
            DeleteService(oldSvc);
            CloseServiceHandle(oldSvc);
            Sleep(400);
        }
    }
    killProcessByName(L"winrubilnik-daemon.exe");
    killProcessByName(L"rubilnik-daemon.exe");
    killProcessByName(L"RubilnikApp.exe");

    std::error_code legacyEc;
    updateMachinePath(legacyPfDir.wstring(), false);
    fs::remove_all(legacyPfDir, legacyEc);
    fs::remove_all(fs::path(L"C:\\ProgramData\\Rubilnik"), legacyEc);

    fs::path dstDir(toWide(RubilnikPaths::programFilesDir()));
    std::error_code ec;
    fs::create_directories(dstDir, ec);
    if (ec) {
        CloseServiceHandle(scm);
        return {InstallResult::Status::Failed, false, "Не удалось создать папку установки: " + ec.message()};
    }

    fs::path dataDir(toWide(RubilnikPaths::programDataDir()));
    fs::create_directories(dataDir, ec);

    bool copiedApp = false;
    auto copyFile = [&](const fs::path& from, const fs::path& to) -> bool {
        if (fs::equivalent(from, to, ec)) return true;
        return CopyFileW(from.c_str(), to.c_str(), FALSE) != FALSE;
    };

    if (!copyFile(srcDaemon, dstDir / L"winrubilnik-daemon.exe")) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return {InstallResult::Status::Failed, false, "Не удалось скопировать winrubilnik-daemon.exe: " + formatError(err)};
    }
    if (!copyFile(srcCli, dstDir / L"winrubilnik-cli.exe")) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return {InstallResult::Status::Failed, false, "Не удалось скопировать winrubilnik-cli.exe: " + formatError(err)};
    }
    if (fs::exists(srcApp)) {
        if (!fs::equivalent(srcApp, dstDir / L"WinRubilnik.exe", ec)) {
            CopyFileW(srcApp.c_str(), (dstDir / L"WinRubilnik.exe").c_str(), FALSE);
            copiedApp = true;
        }
    }

    std::wstring binPath = L"\"" + (dstDir / L"winrubilnik-daemon.exe").wstring() + L"\"";
    SC_HANDLE svc = CreateServiceW(
        scm,
        RubilnikPaths::kServiceName,
        L"WinRubilnik Anti-Leak Protection",
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL,
        binPath.c_str(),
        nullptr,
        nullptr,
        L"BFE\0",
        nullptr,
        nullptr);

    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return {InstallResult::Status::Failed, copiedApp, "Не удалось зарегистрировать службу Windows: " + formatError(err)};
    }

    SERVICE_DESCRIPTIONW desc{};
    desc.lpDescription = const_cast<LPWSTR>(L"Kill switch для ИИ-сервисов через Windows Filtering Platform (только через VPN-туннель).");
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    SC_ACTION restartAction{};
    restartAction.Type = SC_ACTION_RESTART;
    restartAction.Delay = 5000;
    SERVICE_FAILURE_ACTIONSW failureActions{};
    failureActions.dwResetPeriod = 60;
    failureActions.cActions = 1;
    failureActions.lpsaActions = &restartAction;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &failureActions);

    grantAuthenticatedUsersStartAccess(svc);

    // Start briefly to verify the pipe comes up; it will idle-exit after 15s while guard is off.
    StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    updateMachinePath(dstDir.wstring(), true);

    bool pipeReady = false;
    for (int i = 0; i < 20; ++i) {
        if (WaitNamedPipeW(RubilnikPaths::kPipeName, 200) || GetLastError() == ERROR_PIPE_BUSY) {
            pipeReady = true;
            break;
        }
        Sleep(150);
    }

    if (!pipeReady) {
        return {InstallResult::Status::Failed, copiedApp, "Служба установлена, но не подняла канал IPC"};
    }
    return {InstallResult::Status::Succeeded, copiedApp, "Служба защиты установлена и готова к работе."};
}

InstallResult SystemInstaller::uninstall(bool removeInstalledFiles) {
    namespace fs = std::filesystem;
    if (RubilnikClient::isDaemonAwake()) {
        RubilnikClient::send(IPCCommand(IPCCommand::Kind::DisableGuard), 5);
        RubilnikClient::send(IPCCommand(IPCCommand::Kind::Resume), 5);
    }
    ProcessManager::shared().resumeAllStopped();

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        DWORD err = GetLastError();
        return {InstallResult::Status::Failed, false, "Нужны права администратора для удаления службы: " + formatError(err)};
    }

    for (const wchar_t* svcName : {RubilnikPaths::kServiceName, L"RubilnikService"}) {
        if (SC_HANDLE svc = OpenServiceW(scm, svcName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)) {
            stopAndWaitForService(svc);
            DeleteService(svc);
            CloseServiceHandle(svc);
            Sleep(300);
        }
    }
    CloseServiceHandle(scm);

    killProcessByName(L"winrubilnik-daemon.exe");
    killProcessByName(L"rubilnik-daemon.exe");

    std::error_code ec;
    fs::remove_all(fs::path(toWide(RubilnikPaths::programDataDir())), ec);

    if (removeInstalledFiles) {
        fs::path pfDir(toWide(RubilnikPaths::programFilesDir()));
        updateMachinePath(pfDir.wstring(), false);
        fs::remove(pfDir / L"winrubilnik-daemon.exe", ec);
        fs::remove(pfDir / L"winrubilnik-cli.exe", ec);
        if (!fs::remove(pfDir / L"WinRubilnik.exe", ec)) {
            MoveFileExW((pfDir / L"WinRubilnik.exe").c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        fs::remove(pfDir, ec);
    }

    return {InstallResult::Status::Succeeded, false, "WinRubilnik удалён, правила фаервола сняты."};
}

InstallResult SystemInstaller::runElevatedAction(const std::string& cliPath, const std::string& flag) {
    std::wstring wcli = toWide(cliPath);
    std::wstring wflag = toWide(flag);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = wcli.c_str();
    sei.lpParameters = wflag.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei)) {
        DWORD err = GetLastError();
        if (err == ERROR_CANCELLED) {
            return {InstallResult::Status::Cancelled, false, "Отменено пользователем"};
        }
        return {InstallResult::Status::Failed, false, "Не удалось запросить права администратора: " + formatError(err)};
    }

    DWORD exitCode = 1;
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 60000);
        GetExitCodeProcess(sei.hProcess, &exitCode);
        CloseHandle(sei.hProcess);
    }

    if (exitCode == 0) {
        return {InstallResult::Status::Succeeded, false, "Операция выполнена успешно"};
    }
    return {InstallResult::Status::Failed, false, "Ошибка выполнения (код " + std::to_string(exitCode) + ")"};
}

}  // namespace rubilnik
