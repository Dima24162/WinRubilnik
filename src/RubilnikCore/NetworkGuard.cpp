#include "NetworkGuard.hpp"
#include "Json.hpp"
#include "StringUtil.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
#include <winhttp.h>
#include <wtsapi32.h>

#include <chrono>
#include <mutex>
#include <vector>

namespace rubilnik {

namespace {

void ensureWinsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

int64_t currentEpochMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

bool containsAny(const std::string& haystack, std::initializer_list<const char*> needles) {
    for (const char* n : needles) {
        if (haystack.find(n) != std::string::npos) return true;
    }
    return false;
}

bool readProxySettingsFromKey(HKEY root, const wchar_t* subkey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return false;

    bool active = false;
    DWORD enabled = 0;
    DWORD size = sizeof(enabled);
    DWORD type = 0;
    if (RegQueryValueExW(hKey, L"ProxyEnable", nullptr, &type, reinterpret_cast<LPBYTE>(&enabled), &size) == ERROR_SUCCESS) {
        if (type == REG_DWORD && enabled != 0) active = true;
    }

    if (!active) {
        wchar_t pacBuf[1024] = {};
        size = sizeof(pacBuf);
        if (RegQueryValueExW(hKey, L"AutoConfigURL", nullptr, &type, reinterpret_cast<LPBYTE>(pacBuf), &size) == ERROR_SUCCESS) {
            if ((type == REG_SZ || type == REG_EXPAND_SZ) && wcslen(pacBuf) > 0) active = true;
        }
    }

    RegCloseKey(hKey);
    return active;
}

std::optional<std::string> httpGetString(const std::wstring& urlStr, int timeoutMs, bool bypassProxy, int* outStatusCode = nullptr) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = _countof(path);

    if (!WinHttpCrackUrl(urlStr.c_str(), static_cast<DWORD>(urlStr.size()), 0, &uc)) {
        return std::nullopt;
    }

    DWORD accessType = bypassProxy ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    HINTERNET hSession = WinHttpOpen(L"Rubilnik/1.0", accessType, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return std::nullopt;

    WinHttpSetTimeouts(hSession, timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return std::nullopt;
    }

    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    const wchar_t* targetPath = (wcslen(path) > 0) ? path : L"/";
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", targetPath, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return std::nullopt;
    }

    BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
              && WinHttpReceiveResponse(hRequest, nullptr);
    if (!ok) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return std::nullopt;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
    if (outStatusCode) *outStatusCode = static_cast<int>(statusCode);

    std::string body;
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
        std::string chunk(avail, '\0');
        DWORD readBytes = 0;
        if (!WinHttpReadData(hRequest, chunk.data(), avail, &readBytes) || readBytes == 0) break;
        chunk.resize(readBytes);
        body += chunk;
        if (body.size() > 262144) break;
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return body;
}

}  // namespace

NetworkGuard& NetworkGuard::shared() {
    static NetworkGuard instance;
    return instance;
}

bool NetworkGuard::isVirtualSwitchAdapter(const std::string& friendlyName, const std::string& description) {
    std::string combined = toLower(friendlyName) + " " + toLower(description);
    return containsAny(combined, {
        "teredo", "isatap", "6to4", "ip-https", "loopback",
        "hyper-v", "vethernet", "vmware", "virtualbox", "wsl", "docker", "bluetooth"
    });
}

bool NetworkGuard::isTunnelAdapter(uint32_t ifType, const std::string& friendlyName, const std::string& description) {
    if (isVirtualSwitchAdapter(friendlyName, description)) {
        return false;
    }

    if (ifType == IF_TYPE_TUNNEL || ifType == IF_TYPE_PPP) {
        return true;
    }

    std::string nameLower = toLower(friendlyName);
    if (startsWith(nameLower, "tun") || startsWith(nameLower, "utun") || startsWith(nameLower, "tap")) {
        return true;
    }

    std::string combined = nameLower + " " + toLower(description);
    // Windows VPN / TUN adapters (Happ Xray TUN, Happ TUN / tun2proxy, sing-box, WireGuard, Wintun, OpenVPN, etc.)
    // often register as IF_TYPE_PROP_VIRTUAL (53) or IF_TYPE_ETHERNET_CSMACD (6).
    return containsAny(combined, {
        "happ", "xray", "tun2proxy", "sing-box", "sing-tun", "singbox",
        "wintun", "wireguard", "tap-windows", "openvpn", "amnezia",
        "tailscale", "cloudflarewarp", "warp", "mullvad", "protonvpn",
        "outline", "nekobox", "nekoray", "hiddify", "v2ray", "clash",
        "anyconnect", "fortissl", "fortinet", "globalprotect", "juniper",
        "utun", "tun0", "tun1", "wan miniport", "tunnel", "vpn"
    });
}

bool NetworkGuard::isPrivateIPv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    (void)c;
    (void)d;
    if (a == 10 || a == 127 || a == 0 || a >= 224) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a == 169 && b == 254) return true;
    if (a == 100 && b >= 64 && b <= 127) return true;
    if (a == 198 && (b == 18 || b == 19)) return true;
    return false;
}

std::vector<NetworkInterfaceInfo> NetworkGuard::listInterfaces() const {
    ensureWinsock();
    ULONG bufLen = 16384;
    std::vector<uint8_t> buffer(bufLen);
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &bufLen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(bufLen);
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &bufLen);
    }
    if (rc != NO_ERROR) return {};

    std::vector<NetworkInterfaceInfo> out;
    for (PIP_ADAPTER_ADDRESSES aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()); aa != nullptr; aa = aa->Next) {
        NetworkInterfaceInfo info;
        info.ifIndex = aa->IfIndex;
        info.luid = aa->Luid.Value;
        info.name = aa->FriendlyName ? toUtf8(aa->FriendlyName) : (aa->AdapterName ? aa->AdapterName : "unknown");
        info.description = aa->Description ? toUtf8(aa->Description) : "";
        info.ifType = aa->IfType;
        info.isUp = (aa->OperStatus == IfOperStatusUp);
        info.isTunnel = isTunnelAdapter(info.ifType, info.name, info.description);

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                uint32_t hostOrder = ntohl(sin->sin_addr.s_addr);
                if ((hostOrder >> 16) == 0xA9FE) continue;  // skip 169.254.0.0/16
                info.ipv4HostOrder = hostOrder;
                break;
            }
        }
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<uint64_t> NetworkGuard::activeTunnelLuids() const {
    std::vector<uint64_t> out;
    for (const auto& iface : listInterfaces()) {
        if (iface.isUp && iface.isTunnel && iface.luid != 0) {
            out.push_back(iface.luid);
        }
    }
    return out;
}

std::vector<NetworkInterfaceInfo> NetworkGuard::physicalInterfaces() const {
    std::vector<NetworkInterfaceInfo> out;
    for (const auto& iface : listInterfaces()) {
        if (!iface.isUp || iface.isTunnel) continue;
        if (iface.ifType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (isVirtualSwitchAdapter(iface.name, iface.description)) continue;
        if (iface.ipv4HostOrder == 0) continue;
        if ((iface.ipv4HostOrder >> 24) == 127) continue;
        out.push_back(iface);
    }
    return out;
}

RouteStatus NetworkGuard::checkRoute(const std::string& target) const {
    ensureWinsock();
    RouteStatus status;
    status.targetHost = target;
    status.timestampMs = currentEpochMs();

    SOCKADDR_INET dest{};
    dest.si_family = AF_INET;
    if (inet_pton(AF_INET, target.c_str(), &dest.Ipv4.sin_addr) != 1) {
        return status;
    }

    MIB_IPFORWARD_ROW2 bestRow{};
    SOCKADDR_INET bestSrc{};
    NETIO_STATUS rc = GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &bestRow, &bestSrc);
    if (rc != NO_ERROR) {
        return status;
    }

    auto interfaces = listInterfaces();
    std::string ifaceName = "if#" + std::to_string(bestRow.InterfaceIndex);
    bool isTunnel = false;
    for (const auto& iface : interfaces) {
        if (iface.luid == bestRow.InterfaceLuid.Value || iface.ifIndex == bestRow.InterfaceIndex) {
            ifaceName = iface.name;
            isTunnel = iface.isTunnel;
            break;
        }
    }

    if (bestRow.NextHop.si_family == AF_INET && bestRow.NextHop.Ipv4.sin_addr.s_addr != 0) {
        char gwBuf[INET_ADDRSTRLEN] = {};
        if (inet_ntop(AF_INET, &bestRow.NextHop.Ipv4.sin_addr, gwBuf, sizeof(gwBuf))) {
            status.gateway = std::string(gwBuf);
        }
    }

    status.interfaceName = ifaceName;
    status.isVPN = isTunnel;
    if (isTunnel) {
        status.tunnelMode = TunnelMode::Tun;
    } else if (checkSystemProxyActive()) {
        status.tunnelMode = TunnelMode::SystemProxy;
    } else {
        status.tunnelMode = TunnelMode::None;
    }
    return status;
}

bool NetworkGuard::checkSystemProxyActive() const {
    const wchar_t* subkey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF) {
        HANDLE hToken = nullptr;
        if (WTSQueryUserToken(sessionId, &hToken)) {
            DWORD len = 0;
            GetTokenInformation(hToken, TokenUser, nullptr, 0, &len);
            if (len > 0) {
                std::vector<uint8_t> tokenBuf(len);
                if (GetTokenInformation(hToken, TokenUser, tokenBuf.data(), len, &len)) {
                    auto* user = reinterpret_cast<TOKEN_USER*>(tokenBuf.data());
                    LPWSTR sidStr = nullptr;
                    if (ConvertSidToStringSidW(user->User.Sid, &sidStr)) {
                        std::wstring fullSubkey = std::wstring(sidStr) + L"\\" + subkey;
                        LocalFree(sidStr);
                        bool active = readProxySettingsFromKey(HKEY_USERS, fullSubkey.c_str());
                        CloseHandle(hToken);
                        return active;
                    }
                }
            }
            CloseHandle(hToken);
        }
    }

    return readProxySettingsFromKey(HKEY_CURRENT_USER, subkey);
}

NetworkGuard::ProbeResult NetworkGuard::probeDirect(const std::string& ip, uint16_t port, const std::string& interfaceName, double timeoutSeconds) const {
    std::string lower = toLower(interfaceName);
    if (lower == "lo0" || lower == "loopback") {
        NetworkInterfaceInfo lo;
        lo.name = interfaceName;
        lo.ifIndex = 1;
        lo.ipv4HostOrder = 0x7F000001;  // 127.0.0.1
        return probeDirect(ip, port, lo, timeoutSeconds);
    }

    for (const auto& iface : listInterfaces()) {
        if (toLower(iface.name) == lower && iface.ipv4HostOrder != 0) {
            return probeDirect(ip, port, iface, timeoutSeconds);
        }
    }
    return ProbeResult::Unavailable;
}

NetworkGuard::ProbeResult NetworkGuard::probeDirect(const std::string& ip, uint16_t port, const NetworkInterfaceInfo& iface, double timeoutSeconds) const {
    ensureWinsock();
    if (iface.ifIndex == 0 || iface.ipv4HostOrder == 0) return ProbeResult::Unavailable;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return ProbeResult::Unavailable;

    auto closeSock = [&]() { closesocket(sock); };

    // Bind to the physical interface's local IPv4 and force egress via IP_UNICAST_IF.
    sockaddr_in localAddr{};
    localAddr.sin_family = AF_INET;
    localAddr.sin_addr.s_addr = htonl(iface.ipv4HostOrder);
    localAddr.sin_port = 0;
    if (bind(sock, reinterpret_cast<sockaddr*>(&localAddr), sizeof(localAddr)) != 0) {
        closeSock();
        return ProbeResult::Unavailable;
    }

    DWORD netIfIndex = htonl(iface.ifIndex);
    setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&netIfIndex), sizeof(netIfIndex));

    u_long nonBlocking = 1;
    ioctlsocket(sock, FIONBIO, &nonBlocking);

    sockaddr_in remoteAddr{};
    remoteAddr.sin_family = AF_INET;
    remoteAddr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &remoteAddr.sin_addr) != 1) {
        closeSock();
        return ProbeResult::Unavailable;
    }

    int rc = connect(sock, reinterpret_cast<sockaddr*>(&remoteAddr), sizeof(remoteAddr));
    if (rc == 0) {
        closeSock();
        return ProbeResult::Connected;
    }
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
        closeSock();
        return ProbeResult::Blocked;
    }

    WSAPOLLFD pfd{};
    pfd.fd = sock;
    pfd.events = POLLOUT;
    int pollMs = static_cast<int>(timeoutSeconds * 1000.0);
    if (pollMs < 50) pollMs = 50;

    int ready = WSAPoll(&pfd, 1, pollMs);
    if (ready <= 0) {
        closeSock();
        return ProbeResult::Unavailable;
    }

    int soError = 0;
    int soLen = sizeof(soError);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &soLen) != 0) {
        closeSock();
        return ProbeResult::Unavailable;
    }
    closeSock();
    if (soError == 0 && !(pfd.revents & POLLERR)) {
        return ProbeResult::Connected;
    }
    return ProbeResult::Blocked;
}

NetworkGuard::LeakProbeReport NetworkGuard::leakProbe(const std::string& probeIP) const {
    LeakProbeReport report;
    for (const auto& iface : physicalInterfaces()) {
        switch (probeDirect(probeIP, 443, iface)) {
            case ProbeResult::Connected:
                report.leaking.push_back(iface.name);
                break;
            case ProbeResult::Blocked:
                report.blocked.push_back(iface.name);
                break;
            case ProbeResult::Unavailable:
                report.untested.push_back(iface.name);
                break;
        }
    }
    return report;
}

std::optional<int> NetworkGuard::httpStatus(const std::string& url) const {
    int statusCode = 0;
    auto body = httpGetString(toWide(url), 8000, true, &statusCode);
    if (!body || statusCode <= 0) return std::nullopt;
    return statusCode;
}

std::set<std::string> NetworkGuard::vpnEndpointHostRoutes() const {
    ensureWinsock();
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR || !table) return {};

    auto ifaces = listInterfaces();
    auto isPhysicalLuid = [&](uint64_t luid) -> bool {
        for (const auto& iface : ifaces) {
            if (iface.luid == luid) {
                return !iface.isTunnel && iface.ifType != IF_TYPE_SOFTWARE_LOOPBACK;
            }
        }
        return false;
    };

    std::set<std::string> out;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.DestinationPrefix.PrefixLength != 32) continue;
        if (row.DestinationPrefix.Prefix.si_family != AF_INET) continue;
        // Static / persistent or protocol-installed host route via a gateway on a physical interface.
        if (row.NextHop.si_family != AF_INET || row.NextHop.Ipv4.sin_addr.s_addr == 0) continue;
        if (!isPhysicalLuid(row.InterfaceLuid.Value)) continue;

        uint32_t addr = ntohl(row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
        uint8_t a = static_cast<uint8_t>((addr >> 24) & 0xFF);
        uint8_t b = static_cast<uint8_t>((addr >> 16) & 0xFF);
        uint8_t c = static_cast<uint8_t>((addr >> 8) & 0xFF);
        uint8_t d = static_cast<uint8_t>(addr & 0xFF);
        if (isPrivateIPv4(a, b, c, d)) continue;

        char buf[INET_ADDRSTRLEN] = {};
        if (inet_ntop(AF_INET, &row.DestinationPrefix.Prefix.Ipv4.sin_addr, buf, sizeof(buf))) {
            out.insert(buf);
        }
    }

    FreeMibTable(table);
    return out;
}

std::optional<GeoIPInfo> NetworkGuard::fetchPublicIP() const {
    int code = 0;
    if (auto body = httpGetString(L"https://ipapi.co/json/", 3500, false, &code); body && code == 200) {
        if (auto parsed = json::parse(*body); parsed && parsed->isObject()) {
            if (const auto* ip = parsed->get("ip"); ip && ip->isString()) {
                GeoIPInfo info;
                info.ip = ip->asString();
                if (const auto* cc = parsed->get("country_code"); cc && cc->isString()) {
                    info.countryCode = cc->asString();
                }
                if (const auto* cn = parsed->get("country_name"); cn && cn->isString()) {
                    info.countryName = cn->asString();
                }
                info.flagEmoji = info.countryCode ? *info.countryCode : "";
                return info;
            }
        }
    }

    if (auto body = httpGetString(L"https://api.ipify.org/", 2500, false, &code); body && code == 200) {
        std::string ip = trim(*body);
        if (!ip.empty() && ip.size() < 46) {
            GeoIPInfo info;
            info.ip = ip;
            info.flagEmoji = "🌐";
            return info;
        }
    }
    return std::nullopt;
}

std::string NetworkGuard::countryLabel(const std::optional<std::string>& code, const std::optional<std::string>& name) {
    if (name && !name->empty()) {
        if (code && !code->empty()) return *code + " · " + *name;
        return *name;
    }
    if (code && !code->empty()) return *code;
    return "";
}

}  // namespace rubilnik
