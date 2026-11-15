using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Rubilnik.Core;

public static class RubilnikPaths
{
    public const string ServiceName = "RubilnikService";
    public const string PipeName = "RubilnikGuardIPC";

    public static string ProgramDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rubilnik");

    public static string ProgramFilesDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Rubilnik");

    public static string ConfigPath => Path.Combine(ProgramDataDir, "config.json");
    public static string FrozenStatePath => Path.Combine(ProgramDataDir, "frozen.json");
    public static string LogPath => Path.Combine(ProgramDataDir, "rubilnik-service.log");
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FirewallAttachMode
{
    None,
    WfpDynamic,
    WfpFallback
}

public sealed class ProcessInfoItem
{
    public int Pid { get; set; }
    public int Ppid { get; set; }
    public string Name { get; set; } = "";
    public bool IsFrozen { get; set; }
    public string Category { get; set; } = "AI";
}

public sealed class RubilnikState
{
    public bool IsGuardActive { get; set; }
    public bool IsPaused { get; set; }
    public int PauseRemainingSeconds { get; set; }
    public string CurrentInterface { get; set; } = "unknown";
    public bool IsVPN { get; set; }
    public TunnelMode TunnelMode { get; set; } = TunnelMode.None;
    public bool IsBreached { get; set; }
    public List<int> FrozenPIDs { get; set; } = [];
    public List<ProcessInfoItem> ProtectedProcesses { get; set; } = [];
    public int PreventedLeakCount { get; set; }
    public int FirewallRuleCount { get; set; }
    public FirewallAttachMode AttachMode { get; set; } = FirewallAttachMode.None;
    public bool? LeakProbePassed { get; set; }
    public DateTimeOffset? LastBreachTime { get; set; }
    public List<string> EnabledServices { get; set; } = [.. TargetDomains.DefaultEnabledServices];
    public bool AutoFreeze { get; set; } = true;
    public string? CustomVPNEndpoint { get; set; }
    public List<string> VpnEndpointIPs { get; set; } = [];
    public string? LastError { get; set; }

    public bool IsFirewallLive => IsGuardActive && !IsPaused && FirewallRuleCount > 0 && AttachMode != FirewallAttachMode.None;
}

public sealed class DaemonConfig
{
    public bool IsGuardActive { get; set; }
    public List<string> EnabledServices { get; set; } = [.. TargetDomains.DefaultEnabledServices];
    public bool AutoFreeze { get; set; } = true;
    public string? CustomVPNEndpoint { get; set; }
    public DateTimeOffset? PausedUntil { get; set; }
    public int PreventedLeakCount { get; set; }
}

public enum IPCCommandKind
{
    Ping,
    Status,
    EnableGuard,
    DisableGuard,
    Pause,
    Unpause,
    SetServices,
    SetVPNEndpoint,
    SetAutoFreeze,
    Freeze,
    Resume,
    SelfTest
}

public sealed class IPCCommand
{
    public IPCCommandKind Kind { get; set; }
    public int Seconds { get; set; }
    public List<string>? Services { get; set; }
    public string? Endpoint { get; set; }
    public bool Enabled { get; set; }
    public int? RequesterPid { get; set; }

    public bool IsReadOnly => Kind is IPCCommandKind.Ping or IPCCommandKind.Status or IPCCommandKind.SelfTest;

    public static IPCCommand Ping() => new() { Kind = IPCCommandKind.Ping };
    public static IPCCommand Status() => new() { Kind = IPCCommandKind.Status };
    public static IPCCommand EnableGuard() => new() { Kind = IPCCommandKind.EnableGuard };
    public static IPCCommand DisableGuard() => new() { Kind = IPCCommandKind.DisableGuard };
    public static IPCCommand Pause(int seconds) => new() { Kind = IPCCommandKind.Pause, Seconds = seconds };
    public static IPCCommand Unpause() => new() { Kind = IPCCommandKind.Unpause };
    public static IPCCommand SetServices(IEnumerable<string> services) => new() { Kind = IPCCommandKind.SetServices, Services = services.ToList() };
    public static IPCCommand SetVPNEndpoint(string endpoint) => new() { Kind = IPCCommandKind.SetVPNEndpoint, Endpoint = endpoint };
    public static IPCCommand SetAutoFreeze(bool enabled) => new() { Kind = IPCCommandKind.SetAutoFreeze, Enabled = enabled };
    public static IPCCommand Freeze(int? requesterPid = null) => new() { Kind = IPCCommandKind.Freeze, RequesterPid = requesterPid };
    public static IPCCommand Resume() => new() { Kind = IPCCommandKind.Resume };
    public static IPCCommand SelfTest() => new() { Kind = IPCCommandKind.SelfTest };
}

public sealed class IPCResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public RubilnikState? State { get; set; }
}

public static class RubilnikJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };
}

public static class RubilnikPipeClient
{
    public static IPCResponse? Send(IPCCommand command, int timeoutMs = 15000)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", RubilnikPaths.PipeName, PipeDirection.InOut, PipeOptions.None);
            pipe.Connect(Math.Min(timeoutMs, 2500));
            pipe.ReadTimeout = timeoutMs;
            pipe.WriteTimeout = 3000;

            var payload = JsonSerializer.SerializeToUtf8Bytes(command, RubilnikJson.Options);
            Span<byte> lenBuf = stackalloc byte[4];
            BitConverter.TryWriteBytes(lenBuf, payload.Length);
            pipe.Write(lenBuf);
            pipe.Write(payload);
            pipe.Flush();

            var respBytes = ReadFramedMessage(pipe);
            if (respBytes is null) return null;
            return JsonSerializer.Deserialize<IPCResponse>(respBytes, RubilnikJson.Options);
        }
        catch
        {
            return null;
        }
    }

    public static byte[]? ReadFramedMessage(Stream stream)
    {
        var lenBuf = new byte[4];
        if (!ReadExact(stream, lenBuf, 0, 4)) return null;
        var length = BitConverter.ToInt32(lenBuf, 0);
        if (length <= 0 || length > 4 * 1024 * 1024) return null;

        var buf = new byte[length];
        return ReadExact(stream, buf, 0, length) ? buf : null;
    }

    public static void WriteFramedMessage(Stream stream, byte[] payload)
    {
        var lenBuf = BitConverter.GetBytes(payload.Length);
        stream.Write(lenBuf, 0, 4);
        stream.Write(payload, 0, payload.Length);
        stream.Flush();
    }

    private static bool ReadExact(Stream stream, byte[] buffer, int offset, int count)
    {
        int readTotal = 0;
        while (readTotal < count)
        {
            int n = stream.Read(buffer, offset + readTotal, count - readTotal);
            if (n <= 0) return false;
            readTotal += n;
        }
        return true;
    }

    public static PipeSecurity CreateServicePipeSecurity()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        return security;
    }
}
