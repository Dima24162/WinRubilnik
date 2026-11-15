using System.IO.Pipes;
using System.ServiceProcess;
using System.Text.Json;
using Rubilnik.Core;

namespace Rubilnik.Service;

internal sealed class RubilnikEngine : IDisposable
{
    private readonly object _stateLock = new();
    private readonly CancellationTokenSource _cts = new();
    private DaemonConfig _config = new();
    private RubilnikState _state = new();
    private string _lastTunnelKey = "";
    private Task? _pipeTask;
    private Task? _monitorTask;

    public void Start()
    {
        Directory.CreateDirectory(RubilnikPaths.ProgramDataDir);
        ProcessManager.Shared.RestoreFrozenRecord(RubilnikPaths.FrozenStatePath);
        LoadConfig();

        _monitorTask = Task.Run(() => MonitorLoopAsync(_cts.Token));
        _pipeTask = Task.Run(() => PipeAcceptLoopAsync(_cts.Token));

        lock (_stateLock)
        {
            if (_config.IsGuardActive)
                ApplyGuardLocked(resolveDns: true);
        }
    }

    public void Stop()
    {
        _cts.Cancel();
        try { Task.WaitAll([_monitorTask ?? Task.CompletedTask, _pipeTask ?? Task.CompletedTask], 2000); }
        catch { }

        lock (_stateLock)
        {
            WfpController.Shared.ClearRules();
            _ = ProcessManager.Shared.ThawAll();
        }
    }

    public void Dispose() => _cts.Dispose();

    private void LoadConfig()
    {
        try
        {
            if (File.Exists(RubilnikPaths.ConfigPath))
            {
                var json = File.ReadAllText(RubilnikPaths.ConfigPath);
                _config = JsonSerializer.Deserialize<DaemonConfig>(json, RubilnikJson.Options) ?? new DaemonConfig();
            }
        }
        catch
        {
            _config = new DaemonConfig();
        }

        _state.IsGuardActive = _config.IsGuardActive;
        _state.EnabledServices = _config.EnabledServices.Count > 0
            ? [.. _config.EnabledServices]
            : [.. TargetDomains.DefaultEnabledServices];
        _state.AutoFreeze = _config.AutoFreeze;
        _state.CustomVPNEndpoint = _config.CustomVPNEndpoint;
        _state.PreventedLeakCount = _config.PreventedLeakCount;
    }

    private void SaveConfigLocked()
    {
        try
        {
            Directory.CreateDirectory(RubilnikPaths.ProgramDataDir);
            File.WriteAllText(RubilnikPaths.ConfigPath, JsonSerializer.Serialize(_config, RubilnikJson.Options));
        }
        catch { }
    }

    private async Task PipeAcceptLoopAsync(CancellationToken token)
    {
        var pipeSecurity = RubilnikPipeClient.CreateServicePipeSecurity();
        while (!token.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    RubilnikPaths.PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    pipeSecurity);

                await server.WaitForConnectionAsync(token);
                var captured = server;
                server = null;
                _ = Task.Run(() => HandlePipeClient(captured), token);
            }
            catch (OperationCanceledException)
            {
                server?.Dispose();
                break;
            }
            catch
            {
                server?.Dispose();
                await Task.Delay(250, token);
            }
        }
    }

    private void HandlePipeClient(NamedPipeServerStream pipe)
    {
        using (pipe)
        {
            var reqBytes = RubilnikPipeClient.ReadFramedMessage(pipe);
            if (reqBytes is null) return;
            IPCCommand? cmd;
            try
            {
                cmd = JsonSerializer.Deserialize<IPCCommand>(reqBytes, RubilnikJson.Options);
            }
            catch
            {
                return;
            }
            if (cmd is null) return;

            var resp = ExecuteCommand(cmd);
            var outBytes = JsonSerializer.SerializeToUtf8Bytes(resp, RubilnikJson.Options);
            RubilnikPipeClient.WriteFramedMessage(pipe, outBytes);
        }
    }

    private IPCResponse ExecuteCommand(IPCCommand cmd)
    {
        lock (_stateLock)
        {
            switch (cmd.Kind)
            {
                case IPCCommandKind.Ping:
                    return new IPCResponse { Success = true, Message = "pong", State = RefreshSnapshotLocked() };

                case IPCCommandKind.Status:
                    return new IPCResponse { Success = true, Message = "ok", State = RefreshSnapshotLocked() };

                case IPCCommandKind.EnableGuard:
                    _config.IsGuardActive = true;
                    _config.PausedUntil = null;
                    SaveConfigLocked();
                    var (ok, err) = ApplyGuardLocked(resolveDns: true);
                    return new IPCResponse
                    {
                        Success = ok,
                        Message = ok ? "Защита включена." : (err ?? "Не удалось загрузить правила WFP."),
                        State = RefreshSnapshotLocked()
                    };

                case IPCCommandKind.DisableGuard:
                    _config.IsGuardActive = false;
                    _config.PausedUntil = null;
                    SaveConfigLocked();
                    WfpController.Shared.ClearRules();
                    _ = ProcessManager.Shared.ThawAll();
                    _state.IsBreached = false;
                    _state.LeakProbePassed = null;
                    _state.LastError = null;
                    return new IPCResponse { Success = true, Message = "Защита выключена.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.Pause:
                    var secs = Math.Clamp(cmd.Seconds, 5, 86400);
                    _config.PausedUntil = DateTimeOffset.UtcNow.AddSeconds(secs);
                    SaveConfigLocked();
                    WfpController.Shared.ClearRules();
                    _ = ProcessManager.Shared.ThawAll();
                    _state.IsBreached = false;
                    _state.LeakProbePassed = null;
                    return new IPCResponse { Success = true, Message = $"Пауза на {secs / 60} мин.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.Unpause:
                    _config.PausedUntil = null;
                    SaveConfigLocked();
                    if (_config.IsGuardActive)
                    {
                        var (uOk, uErr) = ApplyGuardLocked(resolveDns: true);
                        return new IPCResponse
                        {
                            Success = uOk,
                            Message = uOk ? "Защита возобновлена." : (uErr ?? "Ошибка возобновления."),
                            State = RefreshSnapshotLocked()
                        };
                    }
                    return new IPCResponse { Success = true, Message = "Пауза снята.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.SetServices:
                    var valid = (cmd.Services ?? [])
                        .Where(s => TargetDomains.AllServiceKeys.Contains(s))
                        .Distinct()
                        .ToList();
                    _config.EnabledServices = valid;
                    SaveConfigLocked();
                    if (_config.IsGuardActive && !IsPausedLocked())
                        _ = ApplyGuardLocked(resolveDns: true);
                    return new IPCResponse { Success = true, Message = "Список сервисов обновлён.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.SetVPNEndpoint:
                    var raw = (cmd.Endpoint ?? "").Trim();
                    if (string.IsNullOrEmpty(raw))
                    {
                        _config.CustomVPNEndpoint = null;
                        SaveConfigLocked();
                        if (_config.IsGuardActive && !IsPausedLocked()) _ = ApplyGuardLocked(resolveDns: false);
                        return new IPCResponse { Success = true, Message = "VPN-сервер удалён из белого списка.", State = RefreshSnapshotLocked() };
                    }
                    var host = TargetDomains.ParseEndpointHost(raw);
                    if (host is null)
                        return new IPCResponse { Success = false, Message = "Неверный формат адреса или ссылки VPN.", State = RefreshSnapshotLocked() };
                    if (TargetDomains.IsProtectedAIHost(host))
                        return new IPCResponse { Success = false, Message = "Нельзя добавлять адрес ИИ-сервиса в белый список VPN.", State = RefreshSnapshotLocked() };
                    _config.CustomVPNEndpoint = host;
                    SaveConfigLocked();
                    if (_config.IsGuardActive && !IsPausedLocked()) _ = ApplyGuardLocked(resolveDns: false);
                    return new IPCResponse { Success = true, Message = $"VPN-сервер {host} добавлен в белый список.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.SetAutoFreeze:
                    _config.AutoFreeze = cmd.Enabled;
                    SaveConfigLocked();
                    return new IPCResponse { Success = true, Message = cmd.Enabled ? "Авто-заморозка включена." : "Авто-заморозка выключена.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.Freeze:
                    var set = new HashSet<string>(_config.EnabledServices);
                    var items = ProcessManager.Shared.ScanProtectedProcesses(set, cmd.RequesterPid);
                    var frozen = ProcessManager.Shared.Freeze(items);
                    return new IPCResponse { Success = true, Message = $"Заморожено процессов: {frozen.Count}.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.Resume:
                    var thawed = ProcessManager.Shared.ThawAll();
                    _state.IsBreached = false;
                    return new IPCResponse { Success = true, Message = $"Разморожено процессов: {thawed}.", State = RefreshSnapshotLocked() };

                case IPCCommandKind.SelfTest:
                    return RunSelfTestLocked();

                default:
                    return new IPCResponse { Success = false, Message = "Неизвестная команда.", State = RefreshSnapshotLocked() };
            }
        }
    }

    private IPCResponse RunSelfTestLocked()
    {
        var snap = RefreshSnapshotLocked();
        if (!snap.IsFirewallLive)
            return new IPCResponse { Success = false, Message = "❌ Фаервол сейчас не активен.", State = snap };

        var services = new HashSet<string>(_config.EnabledServices);
        var dnsIps = TargetDomains.ResolveHostIPs(services);
        var probeIp = TargetDomains.ProbeIPv4(dnsIps, services);
        if (probeIp is null)
            return new IPCResponse { Success = false, Message = "⚠️ Не найден IPv4-адрес для зонда.", State = snap };

        var phys = NetworkGuard.Shared.PhysicalIPv4Addresses();
        if (phys.Count == 0)
            return new IPCResponse { Success = false, Message = "⚠️ Не найден физический интерфейс с шлюзом для проверки обхода.", State = snap };

        foreach (var (ifName, localIp) in phys)
        {
            var res = NetworkGuard.Shared.ProbeDirect(probeIp, 443, localIp, 1200);
            if (res == ProbeResult.Connected)
            {
                _state.LeakProbePassed = false;
                _state.LastError = $"Прямой трафик к {probeIp} прошёл через {ifName}!";
                return new IPCResponse { Success = false, Message = $"❌ Утечка: соединение к {probeIp} через {ifName} прошло мимо туннеля!", State = RefreshSnapshotLocked() };
            }
            if (res == ProbeResult.Blocked)
            {
                _state.LeakProbePassed = true;
                _state.LastError = null;
                return new IPCResponse { Success = true, Message = $"✓ Зонд: прямое соединение с {probeIp} через {ifName} отклонено WFP.", State = RefreshSnapshotLocked() };
            }
        }

        _state.LeakProbePassed = null;
        return new IPCResponse { Success = true, Message = $"⚠️ Зонд к {probeIp} не получил мгновенного отказа (таймаут).", State = RefreshSnapshotLocked() };
    }

    private async Task MonitorLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(1000, token);
                lock (_stateLock)
                {
                    if (!_config.IsGuardActive) continue;

                    if (_config.PausedUntil is { } until && DateTimeOffset.UtcNow >= until)
                    {
                        _config.PausedUntil = null;
                        SaveConfigLocked();
                        _ = ApplyGuardLocked(resolveDns: true);
                        continue;
                    }

                    if (IsPausedLocked()) continue;

                    var luids = NetworkGuard.Shared.ActiveTunnelLuids();
                    var route = NetworkGuard.Shared.CheckRoute();
                    var key = $"{string.Join(",", luids)}|{route.IsVPN}|{route.Interface}";
                    if (key != _lastTunnelKey)
                    {
                        _lastTunnelKey = key;
                        _ = ApplyGuardLocked(resolveDns: false);
                    }

                    if (_state.IsFirewallLive && route.TunnelMode != TunnelMode.SystemProxy)
                    {
                        if (!route.IsVPN && !_state.IsBreached)
                        {
                            _state.IsBreached = true;
                            _state.LastBreachTime = DateTimeOffset.UtcNow;
                            _config.PreventedLeakCount++;
                            SaveConfigLocked();

                            if (_config.AutoFreeze)
                            {
                                var procs = ProcessManager.Shared.ScanProtectedProcesses(new HashSet<string>(_config.EnabledServices));
                                _ = ProcessManager.Shared.Freeze(procs);
                            }
                        }
                        else if (route.IsVPN && _state.IsBreached)
                        {
                            _state.IsBreached = false;
                            _ = ProcessManager.Shared.ThawAll();
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch { }
        }
    }

    private (bool Success, string? Error) ApplyGuardLocked(bool resolveDns)
    {
        var services = new HashSet<string>(_config.EnabledServices);
        var targets = TargetDomains.StaticCidrs(services);
        if (resolveDns)
            targets.UnionWith(TargetDomains.ResolveHostIPs(services));

        var vpnIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(_config.CustomVPNEndpoint))
        {
            var resolved = TargetDomains.ResolveEndpointIPs(_config.CustomVPNEndpoint).IPs;
            vpnIps.UnionWith(resolved);
        }

        var luids = NetworkGuard.Shared.ActiveTunnelLuids();
        _lastTunnelKey = $"{string.Join(",", luids)}";

        var (ok, err) = WfpController.Shared.ApplyRules(targets, vpnIps, luids);
        _state.VpnEndpointIPs = vpnIps.OrderBy(x => x).ToList();
        _state.LastError = ok ? null : err;
        return (ok, err);
    }

    private bool IsPausedLocked() =>
        _config.PausedUntil is { } until && DateTimeOffset.UtcNow < until;

    private RubilnikState RefreshSnapshotLocked()
    {
        var route = NetworkGuard.Shared.CheckRoute();
        var services = new HashSet<string>(_config.EnabledServices);
        var procs = ProcessManager.Shared.ScanProtectedProcesses(services);
        var paused = IsPausedLocked();
        var rem = paused && _config.PausedUntil is { } u
            ? Math.Max(0, (int)Math.Ceiling((u - DateTimeOffset.UtcNow).TotalSeconds))
            : 0;

        _state.IsGuardActive = _config.IsGuardActive;
        _state.IsPaused = paused;
        _state.PauseRemainingSeconds = rem;
        _state.CurrentInterface = route.Interface;
        _state.IsVPN = route.IsVPN;
        _state.TunnelMode = route.TunnelMode;
        _state.ProtectedProcesses = procs;
        _state.FrozenPIDs = ProcessManager.Shared.FrozenPids;
        _state.PreventedLeakCount = _config.PreventedLeakCount;
        _state.FirewallRuleCount = WfpController.Shared.InstalledRuleCount;
        _state.AttachMode = WfpController.Shared.AttachMode;
        _state.EnabledServices = [.. _config.EnabledServices];
        _state.AutoFreeze = _config.AutoFreeze;
        _state.CustomVPNEndpoint = _config.CustomVPNEndpoint;

        return JsonSerializer.Deserialize<RubilnikState>(
            JsonSerializer.Serialize(_state, RubilnikJson.Options), RubilnikJson.Options)!;
    }
}

internal sealed class RubilnikWindowsService : ServiceBase
{
    private readonly RubilnikEngine _engine = new();

    public RubilnikWindowsService()
    {
        ServiceName = RubilnikPaths.ServiceName;
    }

    protected override void OnStart(string[] args) => _engine.Start();
    protected override void OnStop() => _engine.Stop();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _engine.Dispose();
        base.Dispose(disposing);
    }
}

internal static class Program
{
    private static void Main(string[] args)
    {
        if (args.Contains("--console", StringComparer.OrdinalIgnoreCase))
        {
            using var engine = new RubilnikEngine();
            engine.Start();
            Console.WriteLine("RubilnikService running in console mode. Press Ctrl+C to exit.");
            var quit = new ManualResetEventSlim(false);
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; quit.Set(); };
            quit.Wait();
            engine.Stop();
            return;
        }

        ServiceBase.Run(new RubilnikWindowsService());
    }
}
