using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
using Rubilnik.Core;

namespace Rubilnik.App;

public sealed class ServiceRowModel : INotifyPropertyChanged
{
    private bool _isEnabled;
    private bool _isProtected;
    private bool _isBreached;

    public string Key { get; }
    public string Badge { get; }
    public string Name { get; }

    public bool IsEnabled
    {
        get => _isEnabled;
        set { if (_isEnabled != value) { _isEnabled = value; OnPropertyChanged(); OnPropertyChanged(nameof(StatusText)); } }
    }

    public bool IsProtected
    {
        get => _isProtected;
        set { if (_isProtected != value) { _isProtected = value; OnPropertyChanged(); OnPropertyChanged(nameof(StatusText)); } }
    }

    public bool IsBreached
    {
        get => _isBreached;
        set { if (_isBreached != value) { _isBreached = value; OnPropertyChanged(); OnPropertyChanged(nameof(StatusText)); } }
    }

    public string StatusText =>
        !IsEnabled ? "выключен" :
        IsBreached ? "заморожен" :
        IsProtected ? "защищён" : "выбран";

    public ServiceRowModel(string key, string badge, string name, bool isEnabled)
    {
        Key = key;
        Badge = badge;
        Name = name;
        _isEnabled = isEnabled;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly DispatcherTimer _timer;
    private bool _isPolling;
    private bool _isApplying;
    private bool _isInstalling;
    private bool _isTesting;
    private bool _serviceRunning;
    private bool _isGuardActive;
    private bool _isPaused;
    private bool _isBreached;
    private bool _isVPN;
    private bool _firewallLive;
    private bool _autoFreeze = true;
    private bool _showExternalIP = true;
    private bool _isSettingsOpen;
    private bool _confirmUninstall;
    private int _pauseRemaining;
    private int _ruleCount;
    private int _processCount;
    private int _frozenCount;
    private int _preventedCount;
    private string _currentInterface = "unknown";
    private string _tunnelMode = "None";
    private string _externalIP = "…";
    private string _countryName = "определение…";
    private string _customVPNHost = "";
    private string _vpnInputText = "";
    private string? _vpnNotice;
    private bool _vpnNoticeIsError;
    private string? _feedbackText;
    private bool? _feedbackSuccess;
    private string? _uninstallError;
    private string _lastIpKey = "";
    private DateTimeOffset _lastIpFetch = DateTimeOffset.MinValue;

    public ObservableCollection<ServiceRowModel> ServiceRows { get; } =
    [
        new("Claude", "C", "Claude (Desktop / CLI)", true),
        new("Cursor", "Cu", "Cursor IDE & Agent", true),
        new("ChatGPT", "G", "ChatGPT & Codex", true),
        new("Gemini", "Ge", "Gemini & Antigravity", false),
        new("Copilot", "Co", "GitHub Copilot", false),
        new("Other", "…", "Perplexity, OpenRouter…", false)
    ];

    public bool ServiceRunning { get => _serviceRunning; set { _serviceRunning = value; OnPropertyChanged(); OnPropertyChanged(nameof(HeroTitle)); OnPropertyChanged(nameof(HeroSubtitle)); OnPropertyChanged(nameof(MasterButtonText)); } }
    public bool IsGuardActive { get => _isGuardActive; set { _isGuardActive = value; OnPropertyChanged(); OnPropertyChanged(nameof(HeroTitle)); OnPropertyChanged(nameof(HeroSubtitle)); OnPropertyChanged(nameof(MasterButtonText)); } }
    public bool IsPaused { get => _isPaused; set { _isPaused = value; OnPropertyChanged(); OnPropertyChanged(nameof(HeroTitle)); OnPropertyChanged(nameof(HeroSubtitle)); OnPropertyChanged(nameof(MasterButtonText)); OnPropertyChanged(nameof(PauseButtonText)); } }
    public bool IsBreached { get => _isBreached; set { _isBreached = value; OnPropertyChanged(); OnPropertyChanged(nameof(HeroTitle)); OnPropertyChanged(nameof(HeroSubtitle)); OnPropertyChanged(nameof(MasterButtonText)); } }
    public bool IsVPN { get => _isVPN; set { _isVPN = value; OnPropertyChanged(); OnPropertyChanged(nameof(VpnShortStatus)); } }
    public bool FirewallLive { get => _firewallLive; set { _firewallLive = value; OnPropertyChanged(); OnPropertyChanged(nameof(FirewallShortStatus)); } }
    public bool AutoFreeze { get => _autoFreeze; set { _autoFreeze = value; OnPropertyChanged(); OnPropertyChanged(nameof(FreezeShortStatus)); } }
    public bool ShowExternalIP { get => _showExternalIP; set { _showExternalIP = value; OnPropertyChanged(); _lastIpKey = ""; RefreshIpIfNeeded(); } }
    public bool IsSettingsOpen { get => _isSettingsOpen; set { _isSettingsOpen = value; if (!value) ConfirmUninstall = false; OnPropertyChanged(); } }
    public bool ConfirmUninstall { get => _confirmUninstall; set { _confirmUninstall = value; OnPropertyChanged(); } }
    public bool IsApplying { get => _isApplying; set { _isApplying = value; OnPropertyChanged(); OnPropertyChanged(nameof(IsBusy)); } }
    public bool IsInstalling { get => _isInstalling; set { _isInstalling = value; OnPropertyChanged(); OnPropertyChanged(nameof(IsBusy)); OnPropertyChanged(nameof(MasterButtonText)); } }
    public bool IsTesting { get => _isTesting; set { _isTesting = value; OnPropertyChanged(); } }
    public bool IsBusy => IsApplying || IsInstalling;

    public int RuleCount { get => _ruleCount; set { _ruleCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(FirewallShortStatus)); OnPropertyChanged(nameof(TelemetrySummary)); } }
    public int ProcessCount { get => _processCount; set { _processCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(TelemetrySummary)); } }
    public int FrozenCount { get => _frozenCount; set { _frozenCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(FreezeShortStatus)); } }
    public int PreventedCount { get => _preventedCount; set { _preventedCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(TelemetrySummary)); } }
    public string CurrentInterface { get => _currentInterface; set { _currentInterface = value; OnPropertyChanged(); } }
    public string TunnelModeText { get => _tunnelMode; set { _tunnelMode = value; OnPropertyChanged(); OnPropertyChanged(nameof(VpnShortStatus)); } }
    public string ExternalIP { get => _externalIP; set { _externalIP = value; OnPropertyChanged(); } }
    public string CountryName { get => _countryName; set { _countryName = value; OnPropertyChanged(); } }
    public string CustomVPNHost { get => _customVPNHost; set { _customVPNHost = value; OnPropertyChanged(); OnPropertyChanged(nameof(VpnBannerText)); } }
    public string VpnInputText { get => _vpnInputText; set { _vpnInputText = value; OnPropertyChanged(); } }
    public string? VpnNotice { get => _vpnNotice; set { _vpnNotice = value; OnPropertyChanged(); } }
    public bool VpnNoticeIsError { get => _vpnNoticeIsError; set { _vpnNoticeIsError = value; OnPropertyChanged(); } }
    public string? FeedbackText { get => _feedbackText; set { _feedbackText = value; OnPropertyChanged(); } }
    public bool? FeedbackSuccess { get => _feedbackSuccess; set { _feedbackSuccess = value; OnPropertyChanged(); } }
    public string? UninstallError { get => _uninstallError; set { _uninstallError = value; OnPropertyChanged(); } }

    public string HeroTitle =>
        !ServiceRunning ? "Служба не установлена" :
        IsBreached ? "VPN оборвался!" :
        IsPaused ? $"Пауза ({_pauseRemaining / 60:D2}:{_pauseRemaining % 60:D2})" :
        IsGuardActive ? (IsVPN ? "Защита активна" : "Туннель не обнаружен") :
        "Защита выключена";

    public string HeroSubtitle =>
        !ServiceRunning ? "Нажмите кнопку ниже для установки службы (UAC)" :
        IsBreached ? "Прямой трафик к ИИ заблокирован WFP" :
        IsPaused ? "Фильтры WFP временно сняты" :
        IsGuardActive ? "Весь трафик ИИ разрешён только через VPN" :
        "Нажмите кнопку ниже, чтобы включить WFP Kill Switch";

    public string MasterButtonText =>
        !ServiceRunning ? (IsInstalling ? "Установка службы…" : "Установить службу защиты") :
        IsBreached ? "Разморозить процессы" :
        IsPaused ? "Возобновить защиту" :
        IsGuardActive ? "Выключить защиту" :
        "Включить защиту";

    public string PauseButtonText => IsPaused ? "Возобновить" : "Пауза 15 мин";
    public string VpnShortStatus => IsVPN ? "активен" : (TunnelModeText == "SystemProxy" ? "прокси" : "нет");
    public string FirewallShortStatus => FirewallLive ? $"{RuleCount} правил" : (IsGuardActive && !IsPaused ? "сбой" : "выкл");
    public string FreezeShortStatus => FrozenCount > 0 ? $"{FrozenCount} проц." : (AutoFreeze ? "готова" : "выкл");
    public string VpnBannerText => string.IsNullOrEmpty(CustomVPNHost) ? "VPN: авто (нажмите ⚙ чтобы добавить ссылку)" : $"VPN-сервер: {CustomVPNHost} • в белом списке";
    public string TelemetrySummary => $"WFP: {RuleCount} правил • Процессов ИИ: {ProcessCount} • Обрывов VPN: {PreventedCount}";

    public MainViewModel()
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
        _ = RefreshAsync();
    }

    public async Task RefreshAsync()
    {
        if (_isPolling) return;
        _isPolling = true;
        try
        {
            var resp = await Task.Run(() => RubilnikPipeClient.Send(IPCCommand.Status(), 1500));
            if (resp?.State is { } s)
            {
                ServiceRunning = true;
                ApplyState(s);
            }
            else
            {
                ServiceRunning = SystemInstaller.IsServiceInstalled();
                IsGuardActive = false;
                FirewallLive = false;
                var route = await Task.Run(() => NetworkGuard.Shared.CheckRoute());
                var procs = await Task.Run(() => ProcessManager.Shared.ScanProtectedProcesses(SelectedKeys()));
                CurrentInterface = route.Interface;
                IsVPN = route.IsVPN;
                TunnelModeText = route.TunnelMode.ToString();
                ProcessCount = procs.Count;
                RefreshIpIfNeeded();
            }
        }
        finally
        {
            _isPolling = false;
        }
    }

    private HashSet<string> SelectedKeys() =>
        ServiceRows.Where(r => r.IsEnabled).Select(r => r.Key).ToHashSet();

    private void ApplyState(RubilnikState s)
    {
        _pauseRemaining = s.PauseRemainingSeconds;
        IsGuardActive = s.IsGuardActive;
        IsPaused = s.IsPaused;
        IsBreached = s.IsBreached;
        CurrentInterface = s.CurrentInterface;
        IsVPN = s.IsVPN;
        TunnelModeText = s.TunnelMode.ToString();
        RuleCount = s.FirewallRuleCount;
        FirewallLive = s.IsFirewallLive && s.LeakProbePassed != false;
        ProcessCount = s.ProtectedProcesses.Count;
        FrozenCount = s.FrozenPIDs.Count;
        PreventedCount = s.PreventedLeakCount;
        AutoFreeze = s.AutoFreeze;
        CustomVPNHost = s.CustomVPNEndpoint ?? "";
        if (string.IsNullOrEmpty(VpnInputText) && !string.IsNullOrEmpty(CustomVPNHost))
            VpnInputText = CustomVPNHost;

        foreach (var row in ServiceRows)
        {
            row.IsEnabled = s.EnabledServices.Contains(row.Key);
            row.IsProtected = IsGuardActive && !IsPaused && FirewallLive;
            row.IsBreached = IsBreached;
        }
        RefreshIpIfNeeded();
    }

    public async Task ExecuteMasterActionAsync()
    {
        if (!ServiceRunning)
        {
            await InstallServiceAsync();
            return;
        }
        if (IsBreached) await SendAsync(IPCCommand.Resume());
        else if (IsPaused) await SendAsync(IPCCommand.Unpause());
        else if (IsGuardActive) await SendAsync(IPCCommand.DisableGuard());
        else await SendAsync(IPCCommand.EnableGuard());
    }

    public async Task TogglePauseAsync()
    {
        if (!ServiceRunning) return;
        await SendAsync(IsPaused ? IPCCommand.Unpause() : IPCCommand.Pause(900));
    }

    public async Task ToggleServiceRowAsync(ServiceRowModel row)
    {
        row.IsEnabled = !row.IsEnabled;
        if (ServiceRunning)
            await SendAsync(IPCCommand.SetServices(SelectedKeys()), quiet: true);
    }

    public async Task SaveVpnEndpointAsync()
    {
        var resp = await SendAsync(IPCCommand.SetVPNEndpoint(VpnInputText), quiet: true);
        if (resp is not null)
        {
            VpnNotice = resp.Message;
            VpnNoticeIsError = !resp.Success;
        }
    }

    public async Task ToggleAutoFreezeAsync() =>
        await SendAsync(IPCCommand.SetAutoFreeze(AutoFreeze), quiet: true);

    public async Task RunSelfTestAsync()
    {
        if (IsTesting) return;
        IsTesting = true;
        FeedbackSuccess = null;
        FeedbackText = "Проверка правил WFP и зонд прямого соединения…";
        try
        {
            var resp = await Task.Run(() => RubilnikPipeClient.Send(IPCCommand.SelfTest(), 20000));
            if (resp is null)
                ShowFeedback("Служба не установлена или не отвечает. Нажмите «Установить службу защиты».", false);
            else
            {
                if (resp.State is not null) ApplyState(resp.State);
                ShowFeedback(resp.Message, resp.Success);
            }
        }
        finally
        {
            IsTesting = false;
        }
    }

    public async Task InstallServiceAsync()
    {
        if (IsInstalling) return;
        IsInstalling = true;
        try
        {
            var res = await Task.Run(SystemInstaller.InstallFromCurrentDirectory);
            if (res.Status == PrivilegedInstallStatus.Succeeded)
            {
                ServiceRunning = true;
                ShowFeedback("Служба RubilnikService установлена и запущена.", true);
                await RefreshAsync();
            }
            else if (res.Status == PrivilegedInstallStatus.Cancelled)
                ShowFeedback("Установка отменена пользователем.", false);
            else
                ShowFeedback($"Ошибка установки: {res.Message}", false);
        }
        finally
        {
            IsInstalling = false;
        }
    }

    public async Task UninstallServiceAsync()
    {
        if (IsInstalling) return;
        IsInstalling = true;
        UninstallError = null;
        try
        {
            var res = await Task.Run(() => SystemInstaller.Uninstall(removeInstallDir: false));
            if (res.Status == PrivilegedInstallStatus.Succeeded)
            {
                ((App)System.Windows.Application.Current).ExitApp();
            }
            else if (res.Status == PrivilegedInstallStatus.Cancelled)
                UninstallError = "Удаление отменено.";
            else
                UninstallError = $"Ошибка удаления: {res.Message}";
        }
        finally
        {
            IsInstalling = false;
        }
    }

    private async Task<IPCResponse?> SendAsync(IPCCommand cmd, bool quiet = false)
    {
        IsApplying = true;
        try
        {
            var resp = await Task.Run(() => RubilnikPipeClient.Send(cmd, 25000));
            if (resp?.State is not null) ApplyState(resp.State);
            if (resp is null) ShowFeedback("Служба не отвечает.", false);
            else if (!resp.Success || !quiet) ShowFeedback(resp.Message, resp.Success);
            return resp;
        }
        finally
        {
            IsApplying = false;
        }
    }

    private void ShowFeedback(string text, bool success)
    {
        FeedbackText = text;
        FeedbackSuccess = success;
    }

    private void RefreshIpIfNeeded()
    {
        if (!ShowExternalIP)
        {
            ExternalIP = "IP скрыт";
            CountryName = "проверка IP отключена";
            return;
        }
        var key = $"{CurrentInterface}|{IsVPN}|{IsBreached}";
        if (key == _lastIpKey || (DateTimeOffset.UtcNow - _lastIpFetch).TotalSeconds < 3) return;
        _lastIpKey = key;
        _lastIpFetch = DateTimeOffset.UtcNow;

        _ = Task.Run(async () =>
        {
            var info = await NetworkGuard.Shared.FetchPublicIPAsync();
            System.Windows.Application.Current?.Dispatcher.Invoke(() =>
            {
                ExternalIP = info?.IP ?? "IP не определён";
                var name = info?.CountryName ?? info?.CountryCode;
                CountryName = string.IsNullOrEmpty(name) ? "страна не определена" : $"{info?.FlagEmoji} {name}".Trim();
            });
        });
    }

    public static void OpenTelegram() =>
        Process.Start(new ProcessStartInfo("https://t.me/forbes_vpn_bot") { UseShellExecute = true });

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
