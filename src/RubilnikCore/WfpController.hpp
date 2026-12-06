#pragma once

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rubilnik {

struct IPv4CIDR {
    uint32_t addrHostOrder = 0;
    uint32_t maskHostOrder = 0;
    uint8_t prefixLength = 32;
};

struct IPv6CIDR {
    std::array<uint8_t, 16> addr{};
    uint8_t prefixLength = 128;
};

struct WfpFilterPlan {
    std::vector<IPv4CIDR> v4Targets;
    std::vector<IPv6CIDR> v6Targets;
    std::vector<IPv4CIDR> v4Endpoints;
    std::vector<IPv6CIDR> v6Endpoints;
    std::vector<uint64_t> tunnelLuids;
    std::vector<std::string> invalidEntries;
};

class WfpController {
public:
    static WfpController& shared();

    static std::optional<IPv4CIDR> parseV4CIDR(const std::string& text);
    static std::optional<IPv6CIDR> parseV6CIDR(const std::string& text);

    static WfpFilterPlan buildPlan(const std::set<std::string>& targetIPs,
                                   const std::set<std::string>& vpnEndpoints = {},
                                   const std::vector<uint64_t>& tunnelLuids = {});

    std::string generateRulesSummary(const std::set<std::string>& targetIPs,
                                     const std::set<std::string>& vpnEndpoints = {},
                                     const std::vector<uint64_t>& tunnelLuids = {}) const;

    std::pair<bool, std::string> validate(const std::set<std::string>& targetIPs,
                                          const std::set<std::string>& vpnEndpoints = {}) const;

    bool loadFilters(const std::set<std::string>& targetIPs,
                     const std::set<std::string>& vpnEndpoints,
                     const std::vector<uint64_t>& tunnelLuids,
                     std::string& errorOut);

    void teardown();
    size_t checkActiveFilterCount();
    bool isFirewallServiceRunning() const;

    std::vector<uint64_t> lastAppliedTunnelLuids() const;

private:
    WfpController() = default;
    ~WfpController();

    bool ensureEngineOpenLocked(std::string& errorOut);
    void closeEngineLocked();

    mutable std::mutex mtx_;
    void* engine_ = nullptr;
    bool providerRegistered_ = false;
    std::vector<uint64_t> activeFilterIds_;
    std::vector<uint64_t> lastTunnelLuids_;
};

}  // namespace rubilnik
