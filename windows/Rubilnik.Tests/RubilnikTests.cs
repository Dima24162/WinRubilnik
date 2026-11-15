using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using Rubilnik.Core;
using Xunit;

namespace Rubilnik.Tests;

public class RubilnikWindowsTests
{
    [Fact]
    public void MatchesOnlyRealAIProcesses()
    {
        Assert.Equal("Claude", ProcessManager.CategoryForExecutablePath(@"C:\Program Files\Claude\Claude.exe"));
        Assert.Equal("Claude", ProcessManager.CategoryForExecutablePath(@"C:\Users\me\AppData\Local\Programs\Claude\claude.exe"));
        Assert.Equal("Cursor", ProcessManager.CategoryForExecutablePath(@"C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe"));
        Assert.Equal("ChatGPT", ProcessManager.CategoryForExecutablePath(@"C:\Tools\codex.exe"));
        Assert.Equal("Gemini", ProcessManager.CategoryForExecutablePath(@"C:\Users\me\AppData\Local\Programs\Antigravity\Antigravity.exe"));
        Assert.Equal("Gemini", ProcessManager.CategoryForExecutablePath(@"C:\Users\me\.gemini\bin\agy.exe"));

        Assert.Null(ProcessManager.CategoryForExecutablePath(@"C:\Users\me\claude-projects\build\server.exe"));
        Assert.Null(ProcessManager.CategoryForExecutablePath(@"C:\Program Files\Rubilnik\rubilnik.exe"));
        Assert.Null(ProcessManager.CategoryForExecutablePath(@"C:\Windows\System32\cmd.exe"));
    }

    [Fact]
    public void CollectProtectedProcessesExcludesShellsAndSelf()
    {
        var tree = new Dictionary<int, RawProcessEntry>
        {
            [4] = new(4, 0, @"C:\Windows\System32\ntoskrnl.exe"),
            [100] = new(100, 4, @"C:\Users\me\AppData\Local\Programs\Antigravity\Antigravity.exe"),
            [101] = new(101, 100, @"C:\Users\me\.gemini\bin\language_server.exe"),
            [102] = new(102, 100, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            [103] = new(103, 102, @"C:\Program Files\Git\cmd\git.exe"),
            [104] = new(104, 102, @"C:\Program Files\Rubilnik\rubilnik.exe"),
            [999] = new(999, 4, @"C:\Program Files\Rubilnik\RubilnikService.exe")
        };

        var found = ProcessManager.CollectProtectedProcesses(
            tree,
            categories: new HashSet<string> { "Gemini" },
            sparing: null,
            currentPid: 999);

        var pids = found.Select(p => p.Pid).ToHashSet();
        Assert.Equal(new HashSet<int> { 100, 101 }, pids);
    }

    [Fact]
    public void AllServiceKeysHaveProcessMatchers()
    {
        var matcherKeys = ProcessManager.Matchers.Select(m => m.Category).ToHashSet();
        Assert.Equal(TargetDomains.AllServiceKeys.ToHashSet(), matcherKeys);
    }

    [Fact]
    public void ParsesVariousVpnEndpointFormats()
    {
        Assert.Equal("203.0.113.10", TargetDomains.ParseEndpointHost("203.0.113.10:443"));
        Assert.Equal("vpn.example.org", TargetDomains.ParseEndpointHost("vless://uuid-1234@vpn.example.org:443?security=reality#MyVPN"));
        Assert.Equal("198.51.100.42", TargetDomains.ParseEndpointHost("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@198.51.100.42:8388#Server"));
        Assert.Equal("proxy.example.net", TargetDomains.ParseEndpointHost("trojan://password@proxy.example.net:443"));
        Assert.Equal("192.0.2.1", TargetDomains.ParseEndpointHost("   192.0.2.1   "));

        var vmessJson = """{"v":"2","add":"vpn.example.org","port":"443","id":"x"}""";
        var vmess = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessJson));
        Assert.Equal("vpn.example.org", TargetDomains.ParseEndpointHost(vmess));
        Assert.Equal("2001:db8::1", TargetDomains.ParseEndpointHost("[2001:db8::1]:443"));
    }

    [Fact]
    public void EndpointParsingRejectsHostileInputs()
    {
        var hostile = new[]
        {
            "1.2.3.4 } pass out quick all #",
            "a.b\npass out all",
            "any",
            "{ 0.0.0.0/0 }",
            "0.0.0.0/0",
            "ss://!!!!",
            ""
        };
        foreach (var item in hostile)
            Assert.Null(TargetDomains.ParseEndpointHost(item));
    }

    [Fact]
    public void ProtectedAIHostsCannotBeAllowListedAsVpn()
    {
        Assert.True(TargetDomains.IsProtectedAIHost("claude.ai"));
        Assert.True(TargetDomains.IsProtectedAIHost("API.Anthropic.com"));
        Assert.True(TargetDomains.IsProtectedAIHost("edge.chatgpt.com"));
        Assert.False(TargetDomains.IsProtectedAIHost("vpn.example.org"));
        Assert.False(TargetDomains.IsProtectedAIHost("notclaude.ai"));
    }

    [Fact]
    public void WfpFilterPlanOrdersAllowlistAboveTunnelAboveBlock()
    {
        var plan = WfpController.BuildFilterPlan(
            targetCidrsOrIps: ["160.79.104.0/23", "2607:6bc0::/48"],
            vpnEndpoints: ["203.0.113.7"],
            tunnelLuids: [123456UL]);

        var vpnAllow = plan.Single(p => p.RemoteCidr.Network.ToString() == "203.0.113.7");
        var tunnelAllowV4 = plan.Single(p => p.Permit && p.LocalInterfaceLuid == 123456UL && !p.IsIPv6);
        var blockV4 = plan.Single(p => !p.Permit && !p.IsIPv6);
        var blockV6 = plan.Single(p => !p.Permit && p.IsIPv6);

        Assert.True(vpnAllow.Permit);
        Assert.True(vpnAllow.Weight > tunnelAllowV4.Weight);
        Assert.True(tunnelAllowV4.Weight > blockV4.Weight);
        Assert.Null(blockV4.LocalInterfaceLuid);
        Assert.True(blockV6.IsIPv6);
    }

    [Fact]
    public void CidrBlockComputesNetworkAndMaskCorrectly()
    {
        Assert.True(CidrBlock.TryParse("160.79.104.7/23", out var v4));
        Assert.Equal("160.79.104.0", v4.Network.ToString());
        Assert.Equal(23, v4.PrefixLength);
        Assert.Equal(0xFFFF_FE00u, v4.ToIPv4MaskHostOrder());

        Assert.True(CidrBlock.TryParse("2607:6bc0::1/48", out var v6));
        Assert.False(v6.IsIPv4);
        Assert.Equal("2607:6bc0::", v6.Network.ToString());
    }

    [Fact]
    public void TunnelAdapterHeuristicRecognizesCommonVpnClients()
    {
        Assert.True(NetworkGuard.IsTunnelInterface("tun0", "Wintun Userspace Tunnel"));
        Assert.True(NetworkGuard.IsTunnelInterface("WireGuard", "WireGuard Tunnel"));
        Assert.True(NetworkGuard.IsTunnelInterface("sing-box", "sing-tun"));
        Assert.False(NetworkGuard.IsTunnelInterface("Ethernet", "Intel(R) Ethernet Connection", NetworkInterfaceType.Ethernet));
    }

    [Fact]
    public void PrivateIPv4DetectionCoversCgnatAndLan()
    {
        Assert.True(NetworkGuard.IsPrivateIPv4([192, 168, 1, 1]));
        Assert.True(NetworkGuard.IsPrivateIPv4([10, 0, 0, 1]));
        Assert.True(NetworkGuard.IsPrivateIPv4([100, 64, 0, 1]));
        Assert.False(NetworkGuard.IsPrivateIPv4([203, 0, 113, 7]));
    }

    [Fact]
    public void ProbeTargetSkipsIPv6AndFakeIPs()
    {
        var ip = TargetDomains.ProbeIPv4(
            ["2606:4700::1", "198.18.0.5", "198.19.3.3", "104.18.2.2"],
            new HashSet<string> { "Cursor" });
        Assert.Equal("104.18.2.2", ip);

        Assert.Equal("160.79.104.10", TargetDomains.ProbeIPv4(["198.18.0.5"], new HashSet<string> { "Claude" }));
        Assert.Null(TargetDomains.ProbeIPv4([], new HashSet<string> { "Cursor" }));
    }

    [Fact]
    public void SystemInstallerGeneratesSafeBatchScripts()
    {
        var install = SystemInstaller.BuildInstallScript(@"C:\Users\Alice\Downloads\Rubilnik", @"C:\Program Files\Rubilnik");
        Assert.Contains("sc create RubilnikService", install);
        Assert.Contains("sc start RubilnikService", install);

        var uninstall = SystemInstaller.BuildUninstallScript(@"C:\Program Files\Rubilnik", @"C:\ProgramData\Rubilnik", true);
        Assert.Contains("sc delete RubilnikService", uninstall);
        Assert.Contains(@"rmdir /S /Q ""C:\ProgramData\Rubilnik""", uninstall);
    }

    [Fact]
    public void DaemonStateSerializesCleanly()
    {
        var cmd = IPCCommand.SetVPNEndpoint("vpn.example.org");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(cmd, RubilnikJson.Options);
        var back = JsonSerializer.Deserialize<IPCCommand>(bytes, RubilnikJson.Options);
        Assert.NotNull(back);
        Assert.Equal(IPCCommandKind.SetVPNEndpoint, back!.Kind);
        Assert.Equal("vpn.example.org", back.Endpoint);
    }
}
