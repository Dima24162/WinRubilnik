#pragma once

#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace rubilnik {

struct AIService {
    std::string key;
    std::string title;
    std::vector<std::string> hosts;
    std::vector<std::string> cidrs;
    bool usesCloudflare = false;
};

class TargetDomains {
public:
    static const std::vector<std::string>& cloudflareCIDRs();
    static const std::vector<std::string>& copilotCIDRs();
    static const std::vector<AIService>& services();
    static const std::vector<std::string>& allServiceKeys();
    static const std::vector<std::string>& defaultEnabledServices();
    static std::vector<std::string> defaultHosts();

    static std::vector<std::string> hostsFor(const std::set<std::string>& keys);
    static std::set<std::string> staticCIDRs(const std::set<std::string>& keys);

    static std::vector<std::string> resolveHost(const std::string& host);
    static std::set<std::string> resolveHosts(const std::vector<std::string>& names, double timeoutSeconds = 5.0);

    static bool isNumericIP(const std::string& text);
    static bool isAcceptableHost(const std::string& text);
    static std::optional<std::string> parseEndpointHost(const std::string& input);
    static bool isProtectedAIHost(const std::string& host);

    static std::pair<std::string, std::set<std::string>> resolveEndpointIPs(const std::string& input);
    static std::set<std::string> resolveHostIPs(const std::set<std::string>& keys);

    static std::optional<std::string> probeIPv4(const std::set<std::string>& ips, const std::set<std::string>& keys);
    static std::optional<std::string> probeIPv4(const std::set<std::string>& keys);
    static std::set<std::string> resolveAllIPs(const std::set<std::string>& keys);
    static std::set<std::string> resolveAllIPs();
};

}  // namespace rubilnik
