using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace Rubilnik.Core;

public enum TunnelMode
{
    Tun,
    SystemProxy,
    None
}

public sealed record RouteStatus(
    string TargetHost,
    string Interface,
    bool IsVPN,
    TunnelMode TunnelMode,
    string? Gateway,
    DateTimeOffset Timestamp);

public sealed record GeoIPInfo(
    string IP,
    string? CountryCode,
    string? CountryName,
    string FlagEmoji);

public enum ProbeResult
{
    Connected,
    Blocked,
    Unavailable
}

public sealed class NetworkGuard
{
    public static readonly NetworkGuard Shared = new();
    public const string RouteProbeAddress = "160.79.104.10";

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(4) };

    [DllImport("iphlpapi.dll")]
    private static extern int GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);

    [DllImport("iphlpapi.dll")]
    private static extern int ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);

    private static readonly string[] TunnelKeywords =
    [
        "utun", "tun", "tap", "wintun", "wireguard", "openvpn", "ppp", "ipsec",
        "sing-box", "singbox", "clash", "mihomo", "hiddify", "nekoray", "nekobox",
        "v2ray", "xray", "amnezia", "proton", "nordlynx", "mullvad", "tailscale",
        "fortinet", "anyconnect", "cisco", "vpn", "shadowrocket", "outline"
    ];

    public static bool IsTunnelInterface(string name, string? description = null, NetworkInterfaceType type = NetworkInterfaceType.Unknown)
    {
        if (type is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel)
            return true;

        var combined = $"{name} {description ?? ""}".ToLowerInvariant();
        return TunnelKeywords.Any(kw => combined.Contains(kw, StringComparison.Ordinal));
    }

    public static bool IsPrivateIPv4(byte[] bytes)
    {
        if (bytes.Length != 4) return false;
        if (bytes[0] == 10 || bytes[0] == 127 || bytes[0] == 0) return true;
        if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
        if (bytes[0] == 192 && bytes[1] == 168) return true;
        if (bytes[0] == 169 && bytes[1] == 254) return true;
        if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) return true; // CGNAT 100.64.0.0/10
        return false;
    }

    public RouteStatus CheckRoute(string target = RouteProbeAddress)
    {
        var ifaces = SafeGetInterfaces();
        NetworkInterface? best = null;

        if (IPAddress.TryParse(target, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var addrBytes = ip.GetAddressBytes();
            var rawAddr = BitConverter.ToUInt32(addrBytes, 0);
            if (OperatingSystem.IsWindows() && GetBestInterface(rawAddr, out var ifIndex) == 0)
            {
                best = ifaces.FirstOrDefault(ni =>
                {
                    try { return ni.GetIPProperties().GetIPv4Properties()?.Index == (int)ifIndex; }
                    catch { return false; }
                });
            }
        }

        if (best is null)
        {
            best = ifaces.FirstOrDefault(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                IsTunnelInterface(ni.Name, ni.Description, ni.NetworkInterfaceType));
        }

        best ??= ifaces.FirstOrDefault(ni =>
            ni.OperationalStatus == OperationalStatus.Up &&
            ni.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            ni.GetIPProperties().GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any)));

        if (best is null)
        {
            return new RouteStatus(target, "unknown", false, TunnelMode.None, null, DateTimeOffset.UtcNow);
        }

        bool hasTun = IsTunnelInterface(best.Name, best.Description, best.NetworkInterfaceType);
        var mode = hasTun ? TunnelMode.Tun : TunnelMode.None;
        if (!hasTun && CheckSystemProxyActive()) mode = TunnelMode.SystemProxy;

        var gw = best.GetIPProperties().GatewayAddresses.FirstOrDefault()?.Address.ToString();
        return new RouteStatus(target, best.Name, hasTun, mode, gw, DateTimeOffset.UtcNow);
    }

    public bool CheckSystemProxyActive()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key is not null)
            {
                var enabled = key.GetValue("ProxyEnable") as int? ?? 0;
                var server = key.GetValue("ProxyServer") as string;
                var autoConfig = key.GetValue("AutoConfigURL") as string;
                if ((enabled == 1 && !string.IsNullOrWhiteSpace(server)) || !string.IsNullOrWhiteSpace(autoConfig))
                    return true;
            }
        }
        catch
        {
            // Under LocalSystem HKCU is the service hive; user-hive check may not apply.
        }
        return false;
    }

    public List<ulong> ActiveTunnelLuids()
    {
        var luids = new List<ulong>();
        if (!OperatingSystem.IsWindows()) return luids;

        foreach (var ni in SafeGetInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            if (!IsTunnelInterface(ni.Name, ni.Description, ni.NetworkInterfaceType))
                continue;

            try
            {
                var idx = (uint)(ni.GetIPProperties().GetIPv4Properties()?.Index ?? 0);
                if (idx > 0 && ConvertInterfaceIndexToLuid(idx, out var luid) == 0 && luid != 0 && !luids.Contains(luid))
                    luids.Add(luid);
            }
            catch
            {
                // IPv6-only adapter fallback
                try
                {
                    var idx6 = (uint)(ni.GetIPProperties().GetIPv6Properties()?.Index ?? 0);
                    if (idx6 > 0 && ConvertInterfaceIndexToLuid(idx6, out var luid) == 0 && luid != 0 && !luids.Contains(luid))
                        luids.Add(luid);
                }
                catch { }
            }
        }
        return luids;
    }

    public List<(string InterfaceName, IPAddress LocalIP)> PhysicalIPv4Addresses()
    {
        var list = new List<(string, IPAddress)>();
        foreach (var ni in SafeGetInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            if (IsTunnelInterface(ni.Name, ni.Description, ni.NetworkInterfaceType))
                continue;

            foreach (var uni in ni.GetIPProperties().UnicastAddresses)
            {
                if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                var b = uni.Address.GetAddressBytes();
                if (b[0] == 169 && b[1] == 254) continue;
                if (!ni.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
                    continue;
                list.Add((ni.Name, uni.Address));
                break;
            }
        }
        return list;
    }

    public ProbeResult ProbeDirect(string ip, int port = 443, IPAddress? bindAddress = null, int timeoutMs = 1000)
    {
        if (!IPAddress.TryParse(ip, out var target) || target.AddressFamily != AddressFamily.InterNetwork)
            return ProbeResult.Unavailable;

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            if (bindAddress is not null)
                socket.Bind(new IPEndPoint(bindAddress, 0));

            var ar = socket.BeginConnect(target, port, null, null);
            bool signaled = ar.AsyncWaitHandle.WaitOne(timeoutMs);
            if (!signaled)
                return ProbeResult.Unavailable;

            socket.EndConnect(ar);
            return ProbeResult.Connected;
        }
        catch (SocketException ex)
        {
            return ex.SocketErrorCode is SocketError.AccessDenied
                or SocketError.ConnectionRefused
                or SocketError.ConnectionReset
                or SocketError.NetworkUnreachable
                or SocketError.HostUnreachable
                ? ProbeResult.Blocked
                : ProbeResult.Unavailable;
        }
        catch
        {
            return ProbeResult.Unavailable;
        }
    }

    public async Task<GeoIPInfo?> FetchPublicIPAsync()
    {
        try
        {
            var json = await Http.GetStringAsync("https://ipapi.co/json/");
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("ip", out var ipEl) && ipEl.GetString() is { Length: > 0 } ip)
            {
                var code = root.TryGetProperty("country_code", out var cc) ? cc.GetString() : null;
                var name = root.TryGetProperty("country_name", out var cn) ? cn.GetString() : null;
                return new GeoIPInfo(ip, code, name, Flag(code));
            }
        }
        catch { }

        try
        {
            var ip = (await Http.GetStringAsync("https://api.ipify.org")).Trim();
            if (!string.IsNullOrEmpty(ip))
                return new GeoIPInfo(ip, null, null, "");
        }
        catch { }

        return null;
    }

    private static string Flag(string? code)
    {
        if (string.IsNullOrWhiteSpace(code) || code.Length != 2) return "";
        var upper = code.ToUpperInvariant();
        if (upper.Any(c => c < 'A' || c > 'Z')) return "";
        return string.Concat(upper.Select(c => char.ConvertFromUtf32(0x1F1E6 + (c - 'A'))));
    }

    private static NetworkInterface[] SafeGetInterfaces()
    {
        try { return NetworkInterface.GetAllNetworkInterfaces(); }
        catch { return []; }
    }
}
