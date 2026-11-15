using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Rubilnik.Core;

public sealed record AIService(
    string Key,
    string Title,
    string[] Hosts,
    string[] Cidrs,
    bool UsesCloudflare);

public readonly record struct CidrBlock(IPAddress Network, byte PrefixLength)
{
    public bool IsIPv4 => Network.AddressFamily == AddressFamily.InterNetwork;

    public static bool TryParse(string text, out CidrBlock block)
    {
        block = default;
        var trimmed = text.Trim();
        var slash = trimmed.IndexOf('/');
        if (slash < 0)
        {
            if (!IPAddress.TryParse(trimmed, out var single)) return false;
            var bits = single.AddressFamily == AddressFamily.InterNetwork ? (byte)32 : (byte)128;
            block = new CidrBlock(MaskAddress(single, bits), bits);
            return true;
        }

        var addrPart = trimmed[..slash];
        var prefixPart = trimmed[(slash + 1)..];
        if (!IPAddress.TryParse(addrPart, out var addr)) return false;
        if (!byte.TryParse(prefixPart, out var prefix)) return false;
        var maxBits = addr.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix > maxBits) return false;
        block = new CidrBlock(MaskAddress(addr, prefix), prefix);
        return true;
    }

    public uint ToIPv4HostOrder()
    {
        var bytes = Network.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    public uint ToIPv4MaskHostOrder()
    {
        if (PrefixLength == 0) return 0;
        return 0xFFFF_FFFFu << (32 - PrefixLength);
    }

    private static IPAddress MaskAddress(IPAddress addr, byte prefix)
    {
        var bytes = addr.GetAddressBytes();
        var fullBytes = prefix / 8;
        var remBits = prefix % 8;
        for (int i = 0; i < bytes.Length; i++)
        {
            if (i < fullBytes) continue;
            if (i == fullBytes && remBits > 0)
            {
                var mask = (byte)(0xFF << (8 - remBits));
                bytes[i] &= mask;
            }
            else
            {
                bytes[i] = 0;
            }
        }
        return new IPAddress(bytes);
    }
}

public static class TargetDomains
{
    public static readonly string[] CloudflareCidrs =
    [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
    ];

    public static readonly AIService[] Services =
    [
        new(
            Key: "Claude",
            Title: "Claude (Desktop / CLI)",
            Hosts: ["api.anthropic.com", "claude.ai", "cdn.anthropic.com", "statsig.anthropic.com", "console.anthropic.com"],
            Cidrs: ["160.79.104.0/23", "2607:6bc0::/48"],
            UsesCloudflare: true
        ),
        new(
            Key: "Cursor",
            Title: "Cursor IDE & Agent",
            Hosts: ["cursor.com", "cursor.sh", "api2.cursor.sh", "repo42.cursor.sh", "auth.cursor.sh", "telemetry.cursor.sh"],
            Cidrs: [],
            UsesCloudflare: true
        ),
        new(
            Key: "ChatGPT",
            Title: "ChatGPT & Codex",
            Hosts: ["api.openai.com", "chatgpt.com", "chat.openai.com", "auth.openai.com", "platform.openai.com", "cdn.oaistatic.com", "ab.chatgpt.com"],
            Cidrs: [],
            UsesCloudflare: true
        ),
        new(
            Key: "Gemini",
            Title: "Google Gemini & Antigravity",
            Hosts:
            [
                "generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com",
                "alkalimakersuite-pa.clients6.google.com",
                "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "antigravity.google",
                "oauth2.googleapis.com", "accounts.google.com"
            ],
            Cidrs:
            [
                "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19",
                "173.194.0.0/16", "108.177.0.0/17", "209.85.128.0/17", "172.253.0.0/16",
                "2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32", "2800:3f0::/32", "2001:4860::/32", "2c0f:fb50::/32"
            ],
            UsesCloudflare: false
        ),
        new(
            Key: "Copilot",
            Title: "GitHub Copilot",
            Hosts: ["api.githubcopilot.com", "copilot-proxy.githubusercontent.com", "default.exp-tas.com"],
            Cidrs: [],
            UsesCloudflare: false
        ),
        new(
            Key: "Other",
            Title: "Другие (Perplexity, OpenRouter…)",
            Hosts: ["perplexity.ai", "api.perplexity.ai", "openrouter.ai", "api.groq.com", "api.deepseek.com", "chat.deepseek.com", "api.mistral.ai", "api.elevenlabs.io"],
            Cidrs: [],
            UsesCloudflare: true
        )
    ];

    public static string[] AllServiceKeys => Services.Select(s => s.Key).ToArray();
    public static readonly string[] DefaultEnabledServices = ["Claude", "Cursor", "ChatGPT"];
    public static string[] DefaultHosts => Services.SelectMany(s => s.Hosts).ToArray();

    private static IEnumerable<AIService> Selected(ISet<string> keys) =>
        Services.Where(s => keys.Contains(s.Key));

    public static string[] Hosts(ISet<string> keys) =>
        Selected(keys).SelectMany(s => s.Hosts).ToArray();

    public static HashSet<string> StaticCidrs(ISet<string> keys)
    {
        var chosen = Selected(keys).ToList();
        var result = new HashSet<string>(chosen.SelectMany(s => s.Cidrs), StringComparer.OrdinalIgnoreCase);
        if (chosen.Any(s => s.UsesCloudflare))
        {
            foreach (var c in CloudflareCidrs) result.Add(c);
        }
        return result;
    }

    public static bool IsNumericIP(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Contains('%')) return false;
        return IPAddress.TryParse(text, out _);
    }

    public static bool IsAcceptableHost(string text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        if (IsNumericIP(text)) return true;
        if (Encoding.UTF8.GetByteCount(text) > 253 || !text.Contains('.')) return false;
        var labels = text.Split('.');
        return labels.All(label =>
            label.Length is > 0 and <= 63 &&
            !label.StartsWith('-') &&
            !label.EndsWith('-') &&
            label.All(ch => ch is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-'));
    }

    public static string[] Resolve(string host)
    {
        if (IsNumericIP(host)) return [host];
        try
        {
            var addrs = Dns.GetHostAddresses(host);
            var list = new List<string>(addrs.Length);
            foreach (var addr in addrs)
            {
                if (IPAddress.IsLoopback(addr) || addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any))
                    continue;
                if (addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv6LinkLocal)
                    continue;
                var s = addr.ToString();
                var pct = s.IndexOf('%');
                if (pct >= 0) s = s[..pct];
                if (!string.IsNullOrEmpty(s)) list.Add(s);
            }
            return list.ToArray();
        }
        catch
        {
            return [];
        }
    }

    public static HashSet<string> Resolve(IEnumerable<string> hosts, TimeSpan? timeout = null)
    {
        var list = hosts.ToList();
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (list.Count == 0) return result;

        var deadline = timeout ?? TimeSpan.FromSeconds(5);
        var gate = new object();
        var tasks = list.Select(h => Task.Run(() =>
        {
            var ips = Resolve(h);
            lock (gate)
            {
                foreach (var ip in ips) result.Add(ip);
            }
        })).ToArray();

        Task.WaitAll(tasks, deadline);
        lock (gate)
        {
            return new HashSet<string>(result, StringComparer.OrdinalIgnoreCase);
        }
    }

    private static string? HostCandidate(string input)
    {
        var str = input.Trim();
        var hasScheme = str.Contains("://", StringComparison.Ordinal);
        var schemeIdx = str.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx >= 0) str = str[(schemeIdx + 3)..];
        if (!hasScheme && str.Contains('/')) return null;

        foreach (var sep in new[] { '#', '?', '/' })
        {
            var idx = str.IndexOf(sep);
            if (idx >= 0) str = str[..idx];
        }

        var at = str.LastIndexOf('@');
        if (at >= 0) str = str[(at + 1)..];

        if (str.StartsWith('['))
        {
            var close = str.IndexOf(']');
            if (close < 0) return null;
            str = str[1..close];
        }
        else
        {
            var colon = str.LastIndexOf(':');
            if (colon >= 0 && !str[..colon].Contains(':'))
            {
                str = str[..colon];
            }
        }

        str = str.ToLowerInvariant();
        if (str is "0.0.0.0" or "::" or "any") return null;
        return IsAcceptableHost(str) ? str : null;
    }

    private static string? DecodeBase64(string text)
    {
        var body = text.Replace('-', '+').Replace('_', '/');
        while (body.Length % 4 != 0) body += '=';
        try
        {
            var bytes = Convert.FromBase64String(body);
            return Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return null;
        }
    }

    public static string? ParseEndpointHost(string input)
    {
        var trimmed = input.Trim();
        if (string.IsNullOrEmpty(trimmed) || Encoding.UTF8.GetByteCount(trimmed) > 4096 || trimmed.Contains('\n'))
            return null;

        var direct = HostCandidate(trimmed);
        if (direct is not null) return direct;

        var schemeIdx = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx < 0) return null;
        var body = trimmed[(schemeIdx + 3)..];
        foreach (var sep in new[] { '#', '?' })
        {
            var idx = body.IndexOf(sep);
            if (idx >= 0) body = body[..idx];
        }

        var decoded = DecodeBase64(body);
        if (decoded is null) return null;

        try
        {
            using var doc = JsonDocument.Parse(decoded);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("add", out var addProp) &&
                addProp.ValueKind == JsonValueKind.String)
            {
                var address = addProp.GetString()?.Trim().ToLowerInvariant() ?? "";
                return IsAcceptableHost(address) ? address : null;
            }
        }
        catch
        {
            // Not JSON (legacy ss://)
        }

        return HostCandidate(decoded);
    }

    public static bool IsProtectedAIHost(string host)
    {
        var lower = host.ToLowerInvariant();
        return DefaultHosts.Any(h => lower == h || lower.EndsWith("." + h, StringComparison.Ordinal));
    }

    public static (string Host, HashSet<string> IPs) ResolveEndpointIPs(string input)
    {
        var host = ParseEndpointHost(input);
        if (host is null) return ("", new HashSet<string>());
        if (IsNumericIP(host)) return (host, new HashSet<string> { host });
        var resolved = Resolve([host]).Where(IsNumericIP).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return (host, resolved);
    }

    public static HashSet<string> ResolveHostIPs(ISet<string> services) =>
        Resolve(Hosts(services));

    public static HashSet<string> BuildTargetSet(ISet<string> services)
    {
        var ips = StaticCidrs(services);
        ips.UnionWith(ResolveHostIPs(services));
        return ips;
    }

    /// Picks a literal IPv4 address for the direct leak probe, skipping IPv6 and fake-IP pools (198.18.0.0/15).
    public static string? ProbeIPv4(IEnumerable<string> resolved, ISet<string> services)
    {
        var list = resolved
            .Select(s => IPAddress.TryParse(s, out var ip) ? ip : null)
            .Where(ip => ip is not null && ip.AddressFamily == AddressFamily.InterNetwork)
            .Cast<IPAddress>()
            .ToList();

        var real = list.FirstOrDefault(ip => !IsFakeIPv4(ip));
        if (real is not null) return real.ToString();

        var first = list.FirstOrDefault();
        if (first is not null) return first.ToString();

        return services.Contains("Claude") ? NetworkGuard.RouteProbeAddress : null;
    }

    public static bool IsFakeIPv4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }
}
