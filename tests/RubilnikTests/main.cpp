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

#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

using namespace rubilnik;

namespace {

int gTotal = 0;
int gFailed = 0;

struct TestFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

#define EXPECT(cond) \
    do { \
        if (!(cond)) { \
            std::ostringstream oss; \
            oss << "Assertion failed at line " << __LINE__ << ": " << #cond; \
            throw TestFailure(oss.str()); \
        } \
    } while (0)

void runTest(const std::string& name, const std::function<void()>& fn) {
    ++gTotal;
    try {
        fn();
        std::cout << "  [PASS] " << name << "\n";
    } catch (const std::exception& ex) {
        ++gFailed;
        std::cout << "  [FAIL] " << name << " -> " << ex.what() << "\n";
    }
}

void testMatchesOnlyRealAIProcesses() {
    auto cat = ProcessManager::categoryForExecutablePath;
    EXPECT(cat("C:\\Program Files\\Claude\\Claude.exe") == "Claude");
    EXPECT(cat("C:\\Users\\me\\AppData\\Local\\AnthropicClaude\\app-1.0\\claude.exe") == "Claude");
    EXPECT(cat("C:\\Users\\me\\.local\\bin\\claude.exe") == "Claude");
    EXPECT(cat("C:\\Users\\me\\AppData\\Local\\Programs\\cursor\\Cursor.exe") == "Cursor");
    EXPECT(cat("C:\\Users\\me\\.local\\bin\\codex.exe") == "ChatGPT");
    EXPECT(cat("C:\\Users\\me\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe") == "Gemini");
    EXPECT(cat("C:\\Users\\me\\.gemini\\bin\\agy.exe") == "Gemini");

    // System text/cursor services or arbitrary user folders must not match.
    EXPECT(!cat("C:\\Windows\\System32\\CursorUIViewService.exe").has_value());
    EXPECT(!cat("C:\\Users\\me\\.claude\\tools\\rg.exe").has_value());
    EXPECT(!cat("C:\\Users\\me\\claude-projects\\build\\server.exe").has_value());
    EXPECT(!cat("C:\\Program Files\\Rubilnik\\rubilnik.exe").has_value());
    EXPECT(!cat("C:\\Windows\\System32\\cmd.exe").has_value());
    EXPECT(!cat("C:\\Program Files\\PowerShell\\7\\pwsh.exe").has_value());
}

void testDoesNotCollectShellsOrOwnChildrenInsideIDE() {
    std::map<int32_t, ProcessSnapshotEntry> tree = {
        {1, {0, "C:\\Windows\\System32\\services.exe", false}},
        {100, {1, "C:\\Users\\me\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe", false}},
        {101, {100, "C:\\Users\\me\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe", false}},
        {102, {101, "C:\\Users\\me\\.gemini\\bin\\language_server_windows_x64.exe", false}},
        {103, {101, "C:\\Program Files\\PowerShell\\7\\pwsh.exe", false}},
        {104, {103, "C:\\Program Files\\Git\\cmd\\git.exe", false}},
        {105, {103, "C:\\Program Files\\Rubilnik\\rubilnik.exe", false}},
        {200, {1, "C:\\Windows\\System32\\cmd.exe", false}},
        {999, {1, "C:\\Program Files\\Rubilnik\\rubilnik-daemon.exe", false}}
    };

    auto daemonFound = ProcessManager::collectProtectedProcesses(tree, std::set<std::string>{"Gemini"}, std::nullopt, {}, 999);
    std::set<int32_t> daemonPIDs;
    for (const auto& p : daemonFound) daemonPIDs.insert(p.pid);
    EXPECT((daemonPIDs == std::set<int32_t>{100, 101, 102}));

    auto cliFound = ProcessManager::collectProtectedProcesses(tree, std::set<std::string>{"Gemini"}, std::nullopt, {}, 105);
    std::set<int32_t> cliPIDs;
    for (const auto& p : cliFound) cliPIDs.insert(p.pid);
    EXPECT(cliPIDs.count(102) == 1);
    EXPECT(cliPIDs.count(103) == 0);
    EXPECT(cliPIDs.count(105) == 0);
    EXPECT(cliPIDs.count(200) == 0);
}

void testAllServiceKeysHaveProcessMatchers() {
    std::set<std::string> matcherKeys;
    for (const auto& m : ProcessManager::matchers()) matcherKeys.insert(m.category);
    const auto& all = TargetDomains::allServiceKeys();
    std::set<std::string> domainKeys(all.begin(), all.end());
    EXPECT(domainKeys == matcherKeys);
}

void testParsesVariousVPNEndpointFormats() {
    EXPECT(TargetDomains::parseEndpointHost("203.0.113.10:443") == "203.0.113.10");
    EXPECT(TargetDomains::parseEndpointHost("vless://uuid-1234@vpn.example.org:443?security=reality#MyVPN") == "vpn.example.org");
    EXPECT(TargetDomains::parseEndpointHost("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@198.51.100.42:8388#Server") == "198.51.100.42");
    EXPECT(TargetDomains::parseEndpointHost("trojan://password@proxy.example.net:443") == "proxy.example.net");
    EXPECT(TargetDomains::parseEndpointHost("   192.0.2.1   ") == "192.0.2.1");
}

void testEndpointParsingNeverYieldsRuleSyntax() {
    EXPECT(TargetDomains::parseEndpointHost("ss://YWVzLTI1Ni1nY206cGFzc0AxLjIuMy40OjQ0Mw==#name") == "1.2.3.4");
    // {"v":"2","add":"vpn.example.org","port":"443","id":"x"} -> base64
    std::string vmess = "vmess://eyJ2IjoiMiIsImFkZCI6InZwbi5leGFtcGxlLm9yZyIsInBvcnQiOiI0NDMiLCJpZCI6IngifQ==";
    EXPECT(TargetDomains::parseEndpointHost(vmess) == "vpn.example.org");
    EXPECT(TargetDomains::parseEndpointHost("http://203.0.113.83:2096/abc/def") == "203.0.113.83");
    EXPECT(TargetDomains::parseEndpointHost("[2001:db8::1]:443") == "2001:db8::1");

    for (const std::string& hostile : {
             std::string("1.2.3.4 } pass out quick all #"),
             std::string("a.b\npass out all"),
             std::string("any"),
             std::string("{ 0.0.0.0/0 }"),
             std::string("0.0.0.0/0"),
             std::string("<rubilnik_ai_targets>"),
             std::string("ss://!!!!"),
             std::string("")}) {
        EXPECT(!TargetDomains::parseEndpointHost(hostile).has_value());
    }
    EXPECT(TargetDomains::resolveEndpointIPs("no-such-host.invalid").second.empty());
    EXPECT((TargetDomains::resolveEndpointIPs("vless://id@203.0.113.9:443?x=1#n").second == std::set<std::string>{"203.0.113.9"}));
}

void testAIHostsCannotBeAllowListedAsVPN() {
    EXPECT(TargetDomains::isProtectedAIHost("claude.ai"));
    EXPECT(TargetDomains::isProtectedAIHost("API.Anthropic.com"));
    EXPECT(TargetDomains::isProtectedAIHost("edge.chatgpt.com"));
    EXPECT(!TargetDomains::isProtectedAIHost("vpn.example.org"));
    EXPECT(!TargetDomains::isProtectedAIHost("notclaude.ai"));
}

void testWfpPlanAndCIDRParsing() {
    auto v4 = WfpController::parseV4CIDR("160.79.104.0/23");
    EXPECT(v4.has_value());
    EXPECT(v4->prefixLength == 23);
    EXPECT(v4->addrHostOrder == 0xA04F6800u);
    EXPECT(v4->maskHostOrder == 0xFFFFFE00u);

    auto v4Host = WfpController::parseV4CIDR("203.0.113.7");
    EXPECT(v4Host.has_value());
    EXPECT(v4Host->prefixLength == 32);
    EXPECT(v4Host->maskHostOrder == 0xFFFFFFFFu);

    auto v6 = WfpController::parseV6CIDR("2607:6bc0::/48");
    EXPECT(v6.has_value());
    EXPECT(v6->prefixLength == 48);
    EXPECT(v6->addr[0] == 0x26 && v6->addr[1] == 0x07 && v6->addr[2] == 0x6b && v6->addr[3] == 0xc0);

    auto plan = WfpController::buildPlan({"160.79.104.0/23", "2607:6bc0::/48"}, {"203.0.113.7"}, {12345});
    EXPECT(plan.v4Targets.size() == 1);
    EXPECT(plan.v6Targets.size() == 1);
    EXPECT(plan.v4Endpoints.size() == 1);
    EXPECT(plan.tunnelLuids.size() == 1);
    EXPECT(plan.invalidEntries.empty());

    auto val = WfpController::shared().validate({"160.79.104.0/23", "2607:6bc0::/48"});
    EXPECT(val.first);
}

void testServiceSelectionControlsRanges() {
    auto claudeOnly = TargetDomains::staticCIDRs({"Claude"});
    EXPECT(claudeOnly.count("160.79.104.0/23") == 1);
    EXPECT(claudeOnly.count("104.16.0.0/13") == 1);
    EXPECT(claudeOnly.count("142.250.0.0/15") == 0);

    auto geminiOnly = TargetDomains::staticCIDRs({"Gemini"});
    EXPECT(geminiOnly.count("142.250.0.0/15") == 1);
    EXPECT(geminiOnly.count("104.16.0.0/13") == 0);

    EXPECT(TargetDomains::staticCIDRs({}).empty());
    auto copilotHosts = TargetDomains::hostsFor({"Copilot"});
    EXPECT(std::find(copilotHosts.begin(), copilotHosts.end(), "api.githubcopilot.com") != copilotHosts.end());
}

void testPrivateAddressesAreNotVPNEndpoints() {
    EXPECT(NetworkGuard::isPrivateIPv4(192, 168, 1, 1));
    EXPECT(NetworkGuard::isPrivateIPv4(10, 0, 0, 1));
    EXPECT(NetworkGuard::isPrivateIPv4(100, 64, 0, 1));
    EXPECT(!NetworkGuard::isPrivateIPv4(203, 0, 113, 7));
}

void testTunnelAdapterDetectionIgnoresPseudoTunnels() {
    EXPECT(!NetworkGuard::isTunnelAdapter(131, "Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter"));
    EXPECT(!NetworkGuard::isTunnelAdapter(131, "isatap.{1234}", "Microsoft ISATAP Adapter"));
    EXPECT(!NetworkGuard::isTunnelAdapter(6, "vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"));
    EXPECT(!NetworkGuard::isTunnelAdapter(6, "Ethernet 3", "VirtualBox Host-Only Ethernet Adapter"));
    EXPECT(NetworkGuard::isVirtualSwitchAdapter("Ethernet 3", "VirtualBox Host-Only Ethernet Adapter"));
    EXPECT(!NetworkGuard::isVirtualSwitchAdapter("Беспроводная сеть", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card"));
    EXPECT(NetworkGuard::isTunnelAdapter(53, "happ-xray", "Happ Tunnel"));
    EXPECT(NetworkGuard::isTunnelAdapter(53, "happ-tun", "Happ Tunnel"));
    EXPECT(NetworkGuard::isTunnelAdapter(53, "tun2proxy", "Wintun Userspace Tunnel"));
    EXPECT(NetworkGuard::isTunnelAdapter(53, "WireGuard Tunnel", "WireGuard Tunnel"));
    EXPECT(NetworkGuard::isTunnelAdapter(53, "sing-tun", "Wintun Userspace Tunnel"));
    EXPECT(NetworkGuard::isTunnelAdapter(23, "VPN Connection", "WAN Miniport (IKEv2)"));
}

void testMutatingCommandsAreNotReadOnly() {
    EXPECT((IPCCommand(IPCCommand::Kind::Status).isReadOnly()));
    EXPECT((IPCCommand(IPCCommand::Kind::Ping).isReadOnly()));
    EXPECT(!(IPCCommand(IPCCommand::Kind::DisableGuard).isReadOnly()));
    EXPECT(!(IPCCommand(IPCCommand::Kind::Freeze).isReadOnly()));
    EXPECT(!(IPCCommand(IPCCommand::Kind::ResetStats).isReadOnly()));

    IPCCommand c;
    c.kind = IPCCommand::Kind::ResetStats;
    auto parsed = IPCCommand::fromJson(c.toJson());
    EXPECT(parsed.has_value() && parsed->kind == IPCCommand::Kind::ResetStats);
}

void testProbeDistinguishesBlockedFromUntested() {
    EXPECT(NetworkGuard::shared().probeDirect("192.0.2.1", 443, "nosuchif0", 0.3) == NetworkGuard::ProbeResult::Unavailable);
    EXPECT(NetworkGuard::shared().probeDirect("127.0.0.1", 9, "lo0", 3.5) == NetworkGuard::ProbeResult::Blocked);
}

void testSlowDNSCannotStallTheFirewall() {
    std::vector<std::string> badHosts;
    for (int i = 0; i < 12; ++i) badHosts.push_back("no-such-host-" + std::to_string(i) + ".invalid");
    auto start = std::chrono::steady_clock::now();
    auto ips = TargetDomains::resolveHosts(badHosts, 1.5);
    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT(ips.empty());
    EXPECT(elapsed < 3.0);
    EXPECT(TargetDomains::resolveHosts({}).empty());
    EXPECT((TargetDomains::resolveHosts({"203.0.113.9"}) == std::set<std::string>{"203.0.113.9"}));
}

void testProbeTargetSkipsIPv6AndFakeIPs() {
    EXPECT(TargetDomains::probeIPv4({"2606:4700::1", "198.18.0.5", "198.19.3.3", "104.18.2.2"}, {"Cursor"}) == "104.18.2.2");
    EXPECT(TargetDomains::probeIPv4({"198.18.0.5"}, {"Claude"}) == "160.79.104.10");
    EXPECT(!TargetDomains::probeIPv4({}, {"Cursor"}).has_value());
}

void testShortTunnelBlinksAreNotDrops() {
    TunnelWatch watch;
    auto step = [&](bool up, double t, bool breached = false, bool live = true) {
        return watch.update(up, live, breached, t);
    };
    EXPECT(step(true, 0) == TunnelWatch::Event::None);
    EXPECT(step(false, 1) == TunnelWatch::Event::None);
    EXPECT(step(false, 3) == TunnelWatch::Event::None);
    EXPECT(step(true, 3.5) == TunnelWatch::Event::None);
    EXPECT(step(false, 4) == TunnelWatch::Event::None);
    EXPECT(step(false, 7.5) == TunnelWatch::Event::None);
    EXPECT(step(false, 8) == TunnelWatch::Event::Dropped);
    EXPECT(step(false, 8.5, true) == TunnelWatch::Event::None);
    EXPECT(step(true, 9, true) == TunnelWatch::Event::Restored);

    watch.reset();
    EXPECT(step(false, 10) == TunnelWatch::Event::None);
    EXPECT(step(false, 60) == TunnelWatch::Event::None);
    EXPECT(step(true, 61) == TunnelWatch::Event::None);
    EXPECT(step(false, 62, false, false) == TunnelWatch::Event::None);
    EXPECT(step(false, 70) == TunnelWatch::Event::None);
}

void testRecognisesVSCodeAndExtensions() {
    auto cat = ProcessManager::categoryForExecutablePath;
    EXPECT(cat("C:\\Users\\me\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe") == "VSCode");
    EXPECT(cat("C:\\Program Files\\Microsoft VS Code Insiders\\Code - Insiders.exe") == "VSCode");
    EXPECT(!cat("C:\\Users\\me\\bin\\code.exe").has_value());
    EXPECT(cat("C:\\Users\\me\\.vscode\\extensions\\anthropic.claude-code-2\\resources\\native-binary\\claude.exe") == "Claude");
}

void testCopilotRotatingAddressesCovered() {
    for (const std::string& key : {"Copilot", "VSCode"}) {
        auto ranges = TargetDomains::staticCIDRs({key});
        EXPECT(ranges.count("140.82.112.22/32") == 1);
        EXPECT(ranges.count("140.82.114.21/32") == 1);
        EXPECT(ranges.count("20.199.39.224/32") == 1);
        EXPECT(ranges.count("140.82.112.0/20") == 0);
    }
}

void testRealProcessFreezeAndResume() {
    namespace fs = std::filesystem;
    // Copy notepad.exe or timeout/ping? No, spawn cmd.exe /c? No, copy current test binary to a temp Cursor.exe with --sleep!
    wchar_t selfPathBuf[MAX_PATH * 2] = {};
    GetModuleFileNameW(nullptr, selfPathBuf, _countof(selfPathBuf));
    fs::path tempDir = fs::temp_directory_path() / ("rbl-test-" + std::to_string(GetCurrentProcessId()));
    fs::path fakeDir = tempDir / "Cursor";
    fs::create_directories(fakeDir);
    fs::path fakeExe = fakeDir / "Cursor.exe";
    fs::copy_file(selfPathBuf, fakeExe, fs::copy_options::overwrite_existing);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmdLine = L"\"" + fakeExe.wstring() + L"\" --sleep-helper";
    BOOL started = CreateProcessW(fakeExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    EXPECT(started != FALSE);
    Sleep(200);

    int32_t pid = static_cast<int32_t>(pi.dwProcessId);
    auto snap = ProcessManager::takeSnapshot();
    EXPECT(snap.count(pid) == 1);
    auto found = ProcessManager::collectProtectedProcesses(snap, std::set<std::string>{"Cursor"}, std::nullopt, {}, 9999999);
    bool containsPid = false;
    for (const auto& item : found) {
        if (item.pid == pid) containsPid = true;
    }
    EXPECT(containsPid);

    ProcessManager mgr;
    auto frozen = mgr.stop({pid});
    EXPECT((frozen == std::vector<int32_t>{pid}));
    Sleep(100);
    auto snap2 = ProcessManager::takeSnapshot();
    EXPECT(snap2.count(pid) == 1 && snap2[pid].isSuspended);

    auto resumed = mgr.resumeProcesses();
    EXPECT((resumed == std::vector<int32_t>{pid}));
    Sleep(100);
    auto snap3 = ProcessManager::takeSnapshot();
    EXPECT(snap3.count(pid) == 1 && !snap3[pid].isSuspended);

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    std::error_code ec;
    fs::remove_all(tempDir, ec);
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc > 1 && std::wstring(argv[1]) == L"--sleep-helper") {
        Sleep(30000);
        return 0;
    }

    std::cout << "Running WinRubilnik unit tests...\n";
    runTest("matchesOnlyRealAIProcesses", testMatchesOnlyRealAIProcesses);
    runTest("doesNotCollectShellsOrOwnChildrenInsideIDE", testDoesNotCollectShellsOrOwnChildrenInsideIDE);
    runTest("allServiceKeysHaveProcessMatchers", testAllServiceKeysHaveProcessMatchers);
    runTest("parsesVariousVPNEndpointFormats", testParsesVariousVPNEndpointFormats);
    runTest("endpointParsingNeverYieldsRuleSyntax", testEndpointParsingNeverYieldsRuleSyntax);
    runTest("aiHostsCannotBeAllowListedAsVPN", testAIHostsCannotBeAllowListedAsVPN);
    runTest("wfpPlanAndCIDRParsing", testWfpPlanAndCIDRParsing);
    runTest("serviceSelectionControlsRanges", testServiceSelectionControlsRanges);
    runTest("privateAddressesAreNotVPNEndpoints", testPrivateAddressesAreNotVPNEndpoints);
    runTest("tunnelAdapterDetectionIgnoresPseudoTunnels", testTunnelAdapterDetectionIgnoresPseudoTunnels);
    runTest("mutatingCommandsAreNotReadOnly", testMutatingCommandsAreNotReadOnly);
    runTest("probeDistinguishesBlockedFromUntested", testProbeDistinguishesBlockedFromUntested);
    runTest("slowDNSCannotStallTheFirewall", testSlowDNSCannotStallTheFirewall);
    runTest("probeTargetSkipsIPv6AndFakeIPs", testProbeTargetSkipsIPv6AndFakeIPs);
    runTest("shortTunnelBlinksAreNotDrops", testShortTunnelBlinksAreNotDrops);
    runTest("recognisesVSCodeAndExtensions", testRecognisesVSCodeAndExtensions);
    runTest("copilotRotatingAddressesCovered", testCopilotRotatingAddressesCovered);
    runTest("realProcessFreezeAndResume", testRealProcessFreezeAndResume);

    std::cout << "\nResult: " << (gTotal - gFailed) << "/" << gTotal << " passed\n";
    return gFailed == 0 ? 0 : 1;
}
