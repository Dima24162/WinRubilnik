#include "WfpController.hpp"
#include "StringUtil.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <rpc.h>

#include <algorithm>
#include <cstring>
#include <sstream>

namespace rubilnik {

namespace {

// {9C7B5C61-8F24-4A7D-9B41-3C2D6E8F0A11}
constexpr GUID kRubilnikProviderGuid = {
    0x9c7b5c61, 0x8f24, 0x4a7d, {0x9b, 0x41, 0x3c, 0x2d, 0x6e, 0x8f, 0x0a, 0x11}
};

// {A21E7C14-35B9-4D8E-8C22-1F4A9E7D2B33}
constexpr GUID kRubilnikSublayerGuid = {
    0xa21e7c14, 0x35b9, 0x4d8e, {0x8c, 0x22, 0x1f, 0x4a, 0x9e, 0x7d, 0x2b, 0x33}
};

std::string formatWin32Error(DWORD code) {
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
    char hexBuf[32];
    std::snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(code));
    if (out.empty()) return hexBuf;
    return out + " (" + hexBuf + ")";
}

void ensureWinsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

constexpr size_t kMaxAddrConditionsPerFilter = 64;

template <typename AddrT, typename FillConditionFn>
DWORD addChunkedFilters(HANDLE engine,
                        const GUID& layerKey,
                        FWP_ACTION_TYPE actionType,
                        uint8_t weightValue,
                        const wchar_t* filterName,
                        const std::vector<AddrT>& addrs,
                        const std::vector<uint64_t>& tunnelLuids,
                        bool requireTunnel,
                        std::vector<uint64_t>& addedIds,
                        FillConditionFn&& fillAddrCondition) {
    if (addrs.empty()) return ERROR_SUCCESS;
    if (requireTunnel && tunnelLuids.empty()) return ERROR_SUCCESS;

    for (size_t offset = 0; offset < addrs.size(); offset += kMaxAddrConditionsPerFilter) {
        size_t count = std::min(kMaxAddrConditionsPerFilter, addrs.size() - offset);
        size_t totalConds = count + (requireTunnel ? tunnelLuids.size() : 0);

        std::vector<FWPM_FILTER_CONDITION0> conds(totalConds);
        // Storage kept alive until FwpmFilterAdd0 completes.
        std::vector<FWP_V4_ADDR_AND_MASK> v4Storage(count);
        std::vector<FWP_V6_ADDR_AND_MASK> v6Storage(count);
        std::vector<UINT64> luidStorage(requireTunnel ? tunnelLuids.size() : 0);

        for (size_t i = 0; i < count; ++i) {
            fillAddrCondition(addrs[offset + i], conds[i], v4Storage[i], v6Storage[i]);
        }

        if (requireTunnel) {
            for (size_t j = 0; j < tunnelLuids.size(); ++j) {
                luidStorage[j] = tunnelLuids[j];
                auto& c = conds[count + j];
                c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_UINT64;
                c.conditionValue.uint64 = &luidStorage[j];
            }
        }

        FWPM_FILTER0 filter{};
        UuidCreate(&filter.filterKey);
        filter.displayData.name = const_cast<wchar_t*>(filterName);
        filter.providerKey = const_cast<GUID*>(&kRubilnikProviderGuid);
        filter.layerKey = layerKey;
        filter.subLayerKey = kRubilnikSublayerGuid;
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = weightValue;
        filter.action.type = actionType;
        filter.numFilterConditions = static_cast<UINT32>(conds.size());
        filter.filterCondition = conds.data();

        UINT64 filterId = 0;
        DWORD rc = FwpmFilterAdd0(engine, &filter, nullptr, &filterId);
        if (rc != ERROR_SUCCESS) return rc;
        addedIds.push_back(filterId);
    }
    return ERROR_SUCCESS;
}

}  // namespace

WfpController& WfpController::shared() {
    static WfpController instance;
    return instance;
}

WfpController::~WfpController() {
    teardown();
}

std::optional<IPv4CIDR> WfpController::parseV4CIDR(const std::string& text) {
    ensureWinsock();
    auto slash = text.find('/');
    std::string ipPart = (slash == std::string::npos) ? text : text.substr(0, slash);
    int prefix = 32;
    if (slash != std::string::npos) {
        std::string pStr = text.substr(slash + 1);
        if (pStr.empty()) return std::nullopt;
        for (unsigned char c : pStr) {
            if (!std::isdigit(c)) return std::nullopt;
        }
        prefix = std::stoi(pStr);
        if (prefix < 0 || prefix > 32) return std::nullopt;
    }

    in_addr addr{};
    if (inet_pton(AF_INET, ipPart.c_str(), &addr) != 1) return std::nullopt;

    IPv4CIDR out;
    out.prefixLength = static_cast<uint8_t>(prefix);
    out.maskHostOrder = (prefix == 0) ? 0u : (~0u << (32 - prefix));
    out.addrHostOrder = ntohl(addr.s_addr) & out.maskHostOrder;
    return out;
}

std::optional<IPv6CIDR> WfpController::parseV6CIDR(const std::string& text) {
    ensureWinsock();
    auto slash = text.find('/');
    std::string ipPart = (slash == std::string::npos) ? text : text.substr(0, slash);
    int prefix = 128;
    if (slash != std::string::npos) {
        std::string pStr = text.substr(slash + 1);
        if (pStr.empty()) return std::nullopt;
        for (unsigned char c : pStr) {
            if (!std::isdigit(c)) return std::nullopt;
        }
        prefix = std::stoi(pStr);
        if (prefix < 0 || prefix > 128) return std::nullopt;
    }

    in6_addr addr{};
    if (inet_pton(AF_INET6, ipPart.c_str(), &addr) != 1) return std::nullopt;

    IPv6CIDR out;
    out.prefixLength = static_cast<uint8_t>(prefix);
    std::memcpy(out.addr.data(), addr.s6_addr, 16);
    return out;
}

WfpFilterPlan WfpController::buildPlan(const std::set<std::string>& targetIPs,
                                       const std::set<std::string>& vpnEndpoints,
                                       const std::vector<uint64_t>& tunnelLuids) {
    WfpFilterPlan plan;
    plan.tunnelLuids = tunnelLuids;
    for (const auto& entry : targetIPs) {
        if (entry.find(':') != std::string::npos) {
            if (auto v6 = parseV6CIDR(entry)) plan.v6Targets.push_back(*v6);
            else plan.invalidEntries.push_back(entry);
        } else {
            if (auto v4 = parseV4CIDR(entry)) plan.v4Targets.push_back(*v4);
            else plan.invalidEntries.push_back(entry);
        }
    }
    for (const auto& entry : vpnEndpoints) {
        if (entry.find(':') != std::string::npos) {
            if (auto v6 = parseV6CIDR(entry)) plan.v6Endpoints.push_back(*v6);
            else plan.invalidEntries.push_back(entry);
        } else {
            if (auto v4 = parseV4CIDR(entry)) plan.v4Endpoints.push_back(*v4);
            else plan.invalidEntries.push_back(entry);
        }
    }
    return plan;
}

std::string WfpController::generateRulesSummary(const std::set<std::string>& targetIPs,
                                                const std::set<std::string>& vpnEndpoints,
                                                const std::vector<uint64_t>& tunnelLuids) const {
    auto plan = buildPlan(targetIPs, vpnEndpoints, tunnelLuids);
    std::ostringstream os;
    os << "# Rubilnik WFP anti-leak plan\n"
       << "permit_vpn_endpoints_v4: " << plan.v4Endpoints.size() << "\n"
       << "permit_vpn_endpoints_v6: " << plan.v6Endpoints.size() << "\n"
       << "tunnel_interfaces: " << plan.tunnelLuids.size() << "\n"
       << "target_v4_cidrs: " << plan.v4Targets.size() << "\n"
       << "target_v6_cidrs: " << plan.v6Targets.size() << "\n";
    return os.str();
}

std::pair<bool, std::string> WfpController::validate(const std::set<std::string>& targetIPs,
                                                     const std::set<std::string>& vpnEndpoints) const {
    auto plan = buildPlan(targetIPs, vpnEndpoints, {});
    if (!plan.invalidEntries.empty()) {
        return {false, "Некорректные адреса/CIDR: " + join(plan.invalidEntries, ", ")};
    }
    if (plan.v4Targets.empty() && plan.v6Targets.empty()) {
        return {false, "Список целевых адресов пуст"};
    }
    return {true, ""};
}

bool WfpController::ensureEngineOpenLocked(std::string& errorOut) {
    if (engine_) return true;

    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = const_cast<wchar_t*>(L"WinRubilnik Dynamic Session");

    HANDLE hEngine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &hEngine);
    if (rc != ERROR_SUCCESS || !hEngine) {
        errorOut = "Не удалось открыть WFP (BFE): " + formatWin32Error(rc);
        return false;
    }

    FWPM_PROVIDER0 provider{};
    provider.providerKey = kRubilnikProviderGuid;
    provider.displayData.name = const_cast<wchar_t*>(L"WinRubilnik Anti-Leak Provider");
    provider.displayData.description = const_cast<wchar_t*>(L"Kills direct non-VPN AI traffic");
    rc = FwpmProviderAdd0(hEngine, &provider, nullptr);
    if (rc != ERROR_SUCCESS && static_cast<HRESULT>(rc) != FWP_E_ALREADY_EXISTS) {
        FwpmEngineClose0(hEngine);
        errorOut = "Не удалось зарегистрировать WFP-провайдер: " + formatWin32Error(rc);
        return false;
    }

    FWPM_SUBLAYER0 sublayer{};
    sublayer.subLayerKey = kRubilnikSublayerGuid;
    sublayer.displayData.name = const_cast<wchar_t*>(L"WinRubilnik Anti-Leak Sublayer");
    sublayer.providerKey = const_cast<GUID*>(&kRubilnikProviderGuid);
    sublayer.weight = 0xFFFF;
    rc = FwpmSubLayerAdd0(hEngine, &sublayer, nullptr);
    if (rc != ERROR_SUCCESS && static_cast<HRESULT>(rc) != FWP_E_ALREADY_EXISTS) {
        FwpmProviderDeleteByKey0(hEngine, &kRubilnikProviderGuid);
        FwpmEngineClose0(hEngine);
        errorOut = "Не удалось создать WFP-подслой: " + formatWin32Error(rc);
        return false;
    }

    engine_ = hEngine;
    providerRegistered_ = true;
    return true;
}

void WfpController::closeEngineLocked() {
    if (!engine_) return;
    HANDLE hEngine = static_cast<HANDLE>(engine_);
    for (UINT64 id : activeFilterIds_) {
        FwpmFilterDeleteById0(hEngine, id);
    }
    activeFilterIds_.clear();
    lastTunnelLuids_.clear();
    if (providerRegistered_) {
        FwpmSubLayerDeleteByKey0(hEngine, &kRubilnikSublayerGuid);
        FwpmProviderDeleteByKey0(hEngine, &kRubilnikProviderGuid);
        providerRegistered_ = false;
    }
    FwpmEngineClose0(hEngine);
    engine_ = nullptr;
}

bool WfpController::loadFilters(const std::set<std::string>& targetIPs,
                                const std::set<std::string>& vpnEndpoints,
                                const std::vector<uint64_t>& tunnelLuids,
                                std::string& errorOut) {
    auto plan = buildPlan(targetIPs, vpnEndpoints, tunnelLuids);
    std::sort(plan.tunnelLuids.begin(), plan.tunnelLuids.end());

    std::lock_guard<std::mutex> lock(mtx_);

    for (int attempt = 0; attempt < 2; ++attempt) {
        if (!ensureEngineOpenLocked(errorOut)) return false;
        HANDLE hEngine = static_cast<HANDLE>(engine_);

        DWORD rc = FwpmTransactionBegin0(hEngine, 0);
        if (rc != ERROR_SUCCESS) {
            closeEngineLocked();
            errorOut = "FwpmTransactionBegin0: " + formatWin32Error(rc);
            continue;
        }

        for (UINT64 id : activeFilterIds_) {
            FwpmFilterDeleteById0(hEngine, id);
        }
        activeFilterIds_.clear();

        auto fillV4 = [](const IPv4CIDR& cidr, FWPM_FILTER_CONDITION0& cond, FWP_V4_ADDR_AND_MASK& v4, FWP_V6_ADDR_AND_MASK&) {
            v4.addr = cidr.addrHostOrder;
            v4.mask = cidr.maskHostOrder;
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V4_ADDR_MASK;
            cond.conditionValue.v4AddrMask = &v4;
        };
        auto fillV6 = [](const IPv6CIDR& cidr, FWPM_FILTER_CONDITION0& cond, FWP_V4_ADDR_AND_MASK&, FWP_V6_ADDR_AND_MASK& v6) {
            std::memcpy(v6.addr, cidr.addr.data(), 16);
            v6.prefixLength = cidr.prefixLength;
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_V6_ADDR_MASK;
            cond.conditionValue.v6AddrMask = &v6;
        };

        std::vector<uint64_t> newIds;

        // Weight 15: Allow VPN server endpoints on any interface so tunnel can reconnect.
        rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 15,
                               L"WinRubilnik Allow VPN Endpoint v4", plan.v4Endpoints, {}, false, newIds, fillV4);
        if (rc == ERROR_SUCCESS) {
            rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, 15,
                                   L"WinRubilnik Allow VPN Endpoint v6", plan.v6Endpoints, {}, false, newIds, fillV6);
        }

        // Weight 10: Allow AI targets ONLY when local egress interface is an active VPN tunnel.
        if (rc == ERROR_SUCCESS && !plan.tunnelLuids.empty()) {
            rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 10,
                                   L"WinRubilnik Allow AI on Tunnel v4", plan.v4Targets, plan.tunnelLuids, true, newIds, fillV4);
            if (rc == ERROR_SUCCESS) {
                rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, 10,
                                       L"WinRubilnik Allow AI on Tunnel v6", plan.v6Targets, plan.tunnelLuids, true, newIds, fillV6);
            }
        }

        // Weight 5: Block AI targets everywhere else (physical interfaces, Wi-Fi, Ethernet).
        if (rc == ERROR_SUCCESS) {
            rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 5,
                                   L"WinRubilnik Block Direct AI v4", plan.v4Targets, {}, false, newIds, fillV4);
        }
        if (rc == ERROR_SUCCESS) {
            rc = addChunkedFilters(hEngine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, 5,
                                   L"WinRubilnik Block Direct AI v6", plan.v6Targets, {}, false, newIds, fillV6);
        }

        if (rc == ERROR_SUCCESS) {
            rc = FwpmTransactionCommit0(hEngine);
            if (rc == ERROR_SUCCESS) {
                activeFilterIds_ = std::move(newIds);
                lastTunnelLuids_ = plan.tunnelLuids;
                errorOut.clear();
                return true;
            }
        }

        FwpmTransactionAbort0(hEngine);
        errorOut = "Не удалось загрузить правила WFP: " + formatWin32Error(rc);
        closeEngineLocked();
    }
    return false;
}

void WfpController::teardown() {
    std::lock_guard<std::mutex> lock(mtx_);
    closeEngineLocked();
}

size_t WfpController::checkActiveFilterCount() {
    std::lock_guard<std::mutex> lock(mtx_);
    if (!engine_) return 0;
    HANDLE hEngine = static_cast<HANDLE>(engine_);

    FWPM_FILTER_ENUM_TEMPLATE0 tmpl{};
    tmpl.providerKey = const_cast<GUID*>(&kRubilnikProviderGuid);
    tmpl.numFilterConditions = 0;

    HANDLE enumHandle = nullptr;
    if (FwpmFilterCreateEnumHandle0(hEngine, &tmpl, &enumHandle) != ERROR_SUCCESS || !enumHandle) {
        return activeFilterIds_.size();
    }

    size_t count = 0;
    while (true) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 numReturned = 0;
        DWORD rc = FwpmFilterEnum0(hEngine, enumHandle, 100, &entries, &numReturned);
        if (rc != ERROR_SUCCESS || numReturned == 0 || !entries) break;
        count += numReturned;
        FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
        if (numReturned < 100) break;
    }
    FwpmFilterDestroyEnumHandle0(hEngine, enumHandle);
    return count;
}

bool WfpController::isFirewallServiceRunning() const {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE bfe = OpenServiceW(scm, L"BFE", SERVICE_QUERY_STATUS);
    if (!bfe) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS status{};
    bool running = QueryServiceStatus(bfe, &status) && status.dwCurrentState == SERVICE_RUNNING;
    CloseServiceHandle(bfe);
    CloseServiceHandle(scm);
    return running;
}

std::vector<uint64_t> WfpController::lastAppliedTunnelLuids() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return lastTunnelLuids_;
}

}  // namespace rubilnik
