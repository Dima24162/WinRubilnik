#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rubilnik {

enum class TunnelMode {
    Tun,
    SystemProxy,
    None
};

inline std::string tunnelModeToString(TunnelMode mode) {
    switch (mode) {
        case TunnelMode::Tun: return "TUN";
        case TunnelMode::SystemProxy: return "System Proxy";
        case TunnelMode::None: return "None";
    }
    return "None";
}

inline TunnelMode tunnelModeFromString(const std::string& s) {
    if (s == "TUN") return TunnelMode::Tun;
    if (s == "System Proxy") return TunnelMode::SystemProxy;
    return TunnelMode::None;
}

struct RouteStatus {
    std::string targetHost;
    std::string interfaceName = "unknown";
    bool isVPN = false;
    TunnelMode tunnelMode = TunnelMode::None;
    std::optional<std::string> gateway;
    int64_t timestampMs = 0;
};

struct GeoIPInfo {
    std::string ip;
    std::optional<std::string> countryCode;
    std::optional<std::string> countryName;
    std::string flagEmoji = "🌐";
};

struct NetworkInterfaceInfo {
    uint32_t ifIndex = 0;
    uint64_t luid = 0;
    std::string name;
    std::string description;
    uint32_t ifType = 0;
    bool isUp = false;
    bool isTunnel = false;
    uint32_t ipv4HostOrder = 0;  // 0 if no non-link-local IPv4
};

class NetworkGuard {
public:
    static constexpr const char* kRouteProbeAddress = "160.79.104.10";

    static NetworkGuard& shared();

    static bool isVirtualSwitchAdapter(const std::string& friendlyName, const std::string& description);
    static bool isTunnelAdapter(uint32_t ifType, const std::string& friendlyName, const std::string& description);
    static bool isPrivateIPv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d);

    std::vector<NetworkInterfaceInfo> listInterfaces() const;
    std::vector<uint64_t> activeTunnelLuids() const;
    std::vector<NetworkInterfaceInfo> physicalInterfaces() const;

    RouteStatus checkRoute(const std::string& target = kRouteProbeAddress) const;
    bool checkSystemProxyActive() const;

    enum class ProbeResult { Connected, Blocked, Unavailable };
    struct LeakProbeReport {
        std::vector<std::string> leaking;
        std::vector<std::string> blocked;
        std::vector<std::string> untested;
    };

    ProbeResult probeDirect(const std::string& ip, uint16_t port, const std::string& interfaceName, double timeoutSeconds = 1.5) const;
    ProbeResult probeDirect(const std::string& ip, uint16_t port, const NetworkInterfaceInfo& iface, double timeoutSeconds = 1.5) const;
    LeakProbeReport leakProbe(const std::string& probeIP) const;

    std::optional<int> httpStatus(const std::string& url) const;
    std::set<std::string> vpnEndpointHostRoutes() const;
    std::optional<GeoIPInfo> fetchPublicIP() const;

    static std::string countryLabel(const std::optional<std::string>& code, const std::optional<std::string>& name);
};

}  // namespace rubilnik
