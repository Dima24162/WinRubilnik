#pragma once

#include <string>

namespace rubilnik {

struct InstallResult {
    enum class Status { Succeeded, Cancelled, Failed };
    Status status = Status::Failed;
    bool copiedToProgramFiles = false;
    std::string message;
};

class SystemInstaller {
public:
    static InstallResult installFromDirectory(const std::string& sourceDir);
    static InstallResult uninstall(bool removeInstalledFiles = true);

    static InstallResult runElevatedAction(const std::string& cliPath, const std::string& flag);
};

}  // namespace rubilnik
