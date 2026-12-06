using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace RubilnikApp
{
    public class UiSettings
    {
        public bool SoundAlerts { get; set; } = true;
        public bool ShowExternalIP { get; set; } = true;
    }

    public class ServiceRowItem : INotifyPropertyChanged
    {
        public string Key { get; set; }
        public string Badge { get; set; }
        public string Name { get; set; }

        private bool _isOn;
        public bool IsOn { get => _isOn; set { _isOn = value; OnChanged(); OnChanged(nameof(StatusText)); OnChanged(nameof(RowForeground)); OnChanged(nameof(BadgeBackground)); OnChanged(nameof(DotColor)); OnChanged(nameof(DotVisibility)); OnChanged(nameof(StatusForeground)); } }

        private bool _isProtected;
        public bool IsProtected { get => _isProtected; set { _isProtected = value; OnChanged(); OnChanged(nameof(StatusText)); OnChanged(nameof(DotColor)); OnChanged(nameof(DotVisibility)); OnChanged(nameof(StatusForeground)); } }

        private bool _isBreached;
        public bool IsBreached { get => _isBreached; set { _isBreached = value; OnChanged(); OnChanged(nameof(StatusText)); OnChanged(nameof(DotVisibility)); OnChanged(nameof(StatusForeground)); } }

        public string StatusText
        {
            get
            {
                if (!IsOn) return "выключен";
                if (IsBreached) return "❄️ пауза";
                return IsProtected ? "защищен" : "выбран";
            }
        }

        public Brush RowForeground => new SolidColorBrush(IsOn ? Colors.White : Color.FromRgb(128, 128, 128));
        public Brush BadgeBackground => new SolidColorBrush(IsOn ? Color.FromArgb(30, 255, 255, 255) : Color.FromArgb(10, 255, 255, 255));
        public Visibility DotVisibility => (IsOn && !IsBreached) ? Visibility.Visible : Visibility.Collapsed;
        public Brush DotColor => new SolidColorBrush(IsProtected ? Color.FromRgb(48, 209, 88) : Color.FromArgb(153, 160, 160, 166));
        public Brush StatusForeground
        {
            get
            {
                if (!IsOn) return new SolidColorBrush(Color.FromArgb(153, 128, 128, 128));
                if (IsBreached) return new SolidColorBrush(Color.FromRgb(102, 204, 255));
                return new SolidColorBrush(Color.FromRgb(160, 160, 166));
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        private void OnChanged([CallerMemberName] string name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public class RubilnikViewModel : INotifyPropertyChanged
    {
        private static readonly string[] AllServiceKeys = { "Claude", "Cursor", "ChatGPT", "Gemini", "Copilot", "VSCode", "Other" };
        private static readonly string[] DefaultServices = { "Claude", "Cursor", "ChatGPT" };

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static string UiSettingsPath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinRubilnik", "ui-settings.json");

        public event Action<string, string, bool> NotificationRequested;
        public event PropertyChangedEventHandler PropertyChanged;

        private readonly DispatcherTimer _timer;
        private bool _isPolling;
        private bool _hasState;
        private int _feedbackToken;
        private int _noticeToken;
        private string _lastIpKey = "";
        private DateTime _lastIpFetch = DateTime.MinValue;
        private DateTime _lastIdleScan = DateTime.MinValue;
        private bool _wasDaemonInstalled = PipeClient.IsDaemonInstalled;

        public ObservableCollection<ServiceRowItem> ServiceRows { get; } = new ObservableCollection<ServiceRowItem>
        {
            new ServiceRowItem { Key = "Claude", Badge = "C", Name = "Claude (Desktop / CLI)", IsOn = true },
            new ServiceRowItem { Key = "Cursor", Badge = "Cu", Name = "Cursor IDE & Agent", IsOn = true },
            new ServiceRowItem { Key = "ChatGPT", Badge = "G", Name = "ChatGPT & Codex", IsOn = true },
            new ServiceRowItem { Key = "Gemini", Badge = "Ge", Name = "Gemini & Antigravity", IsOn = false },
            new ServiceRowItem { Key = "Copilot", Badge = "Co", Name = "GitHub Copilot", IsOn = false },
            new ServiceRowItem { Key = "VSCode", Badge = "VS", Name = "Visual Studio Code", IsOn = false },
            new ServiceRowItem { Key = "Other", Badge = "⋯", Name = "Perplexity, OpenRouter…", IsOn = false }
        };

        public RubilnikViewModel()
        {
            LoadUiSettings();
            RefreshState(force: true);
            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _timer.Tick += (s, e) => RefreshState();
            _timer.Start();
        }

        private bool _isGuardActive;
        public bool IsGuardActive { get => _isGuardActive; set { _isGuardActive = value; OnChanged(); RefreshComputed(); } }

        private bool _isPaused;
        public bool IsPaused { get => _isPaused; set { _isPaused = value; OnChanged(); RefreshComputed(); } }

        private int _pauseRemaining;
        public int PauseRemaining { get => _pauseRemaining; set { _pauseRemaining = value; OnChanged(); OnChanged(nameof(HeroSubtitle)); } }

        private string _currentInterface = "unknown";
        public string CurrentInterface { get => _currentInterface; set { _currentInterface = value; OnChanged(); OnChanged(nameof(HeroSubtitle)); OnChanged(nameof(TunnelInfoText)); } }

        private bool _isVPN;
        public bool IsVPN { get => _isVPN; set { _isVPN = value; OnChanged(); RefreshComputed(); } }

        private string _tunnelMode = "None";
        public string TunnelMode { get => _tunnelMode; set { _tunnelMode = value; OnChanged(); RefreshComputed(); } }

        private string _externalIP = "…";
        public string ExternalIP { get => _externalIP; set { _externalIP = value; OnChanged(); } }

        private string _countryName = "определение…";
        public string CountryName { get => _countryName; set { _countryName = value; OnChanged(); OnChanged(nameof(HeroSubtitle)); } }

        private int _preventedCount;
        public int PreventedCount { get => _preventedCount; set { _preventedCount = value; OnChanged(); OnChanged(nameof(TelemetrySummary)); OnChanged(nameof(CanResetStats)); } }

        private int _protectedProcessCount;
        public int ProtectedProcessCount { get => _protectedProcessCount; set { _protectedProcessCount = value; OnChanged(); OnChanged(nameof(TelemetrySummary)); } }

        private List<int> _frozenPIDs = new List<int>();
        public List<int> FrozenPIDs { get => _frozenPIDs; set { _frozenPIDs = value ?? new List<int>(); OnChanged(); RefreshComputed(); } }

        private int _ruleCount;
        public int RuleCount { get => _ruleCount; set { _ruleCount = value; OnChanged(); RefreshComputed(); } }

        private bool _firewallLive;
        public bool FirewallLive { get => _firewallLive; set { _firewallLive = value; OnChanged(); RefreshComputed(); } }

        private string _lastError;
        public string LastError { get => _lastError; set { _lastError = value; OnChanged(); OnChanged(nameof(HeroSubtitle)); } }

        private bool _daemonRunning;
        public bool DaemonRunning { get => _daemonRunning; set { _daemonRunning = value; OnChanged(); RefreshComputed(); } }

        private bool _isBreached;
        public bool IsBreached { get => _isBreached; set { _isBreached = value; OnChanged(); RefreshComputed(); } }

        private bool _isSettingsScreen;
        public bool IsSettingsScreen { get => _isSettingsScreen; set { _isSettingsScreen = value; OnChanged(); OnChanged(nameof(MainVisibility)); OnChanged(nameof(SettingsVisibility)); } }

        public Visibility MainVisibility => IsSettingsScreen ? Visibility.Collapsed : Visibility.Visible;
        public Visibility SettingsVisibility => IsSettingsScreen ? Visibility.Visible : Visibility.Collapsed;

        private string _customVPNHost = "";
        public string CustomVPNHost { get => _customVPNHost; set { _customVPNHost = value; OnChanged(); OnChanged(nameof(VpnEndpointStatusText)); OnChanged(nameof(VpnEndpointStatusColor)); OnChanged(nameof(SettingsVpnStatusText)); OnChanged(nameof(SettingsVpnStatusVisibility)); } }

        private List<string> _customVPNIPs = new List<string>();
        public List<string> CustomVPNIPs { get => _customVPNIPs; set { _customVPNIPs = value ?? new List<string>(); OnChanged(); OnChanged(nameof(SettingsVpnStatusText)); } }

        private string _vpnInputText = "";
        public string VpnInputText { get => _vpnInputText; set { _vpnInputText = value; OnChanged(); } }

        private string _vpnNotice;
        public string VpnNotice { get => _vpnNotice; set { _vpnNotice = value; OnChanged(); OnChanged(nameof(VpnNoticeVisibility)); OnChanged(nameof(SettingsVpnStatusVisibility)); } }

        private bool _vpnNoticeIsError;
        public bool VpnNoticeIsError { get => _vpnNoticeIsError; set { _vpnNoticeIsError = value; OnChanged(); OnChanged(nameof(VpnNoticeColor)); } }

        private bool _isApplying;
        public bool IsApplying { get => _isApplying; set { _isApplying = value; OnChanged(); RefreshComputed(); } }

        private bool _isInstalling;
        public bool IsInstalling { get => _isInstalling; set { _isInstalling = value; OnChanged(); RefreshComputed(); } }

        private bool _confirmUninstall;
        public bool ConfirmUninstall { get => _confirmUninstall; set { _confirmUninstall = value; OnChanged(); OnChanged(nameof(UninstallPromptVisibility)); OnChanged(nameof(UninstallButtonVisibility)); } }

        private string _uninstallError;
        public string UninstallError { get => _uninstallError; set { _uninstallError = value; OnChanged(); OnChanged(nameof(UninstallErrorVisibility)); } }

        private bool _isTesting;
        public bool IsTesting { get => _isTesting; set { _isTesting = value; OnChanged(); OnChanged(nameof(TestButtonLabel)); } }

        private bool? _testSuccess;
        public bool? TestSuccess { get => _testSuccess; set { _testSuccess = value; OnChanged(); RefreshComputed(); } }

        private string _testFeedback;
        public string TestFeedback { get => _testFeedback; set { _testFeedback = value; OnChanged(); RefreshComputed(); } }

        private bool _autoFreezeProcesses = true;
        public bool AutoFreezeProcesses { get => _autoFreezeProcesses; set { _autoFreezeProcesses = value; OnChanged(); RefreshComputed(); } }

        private bool _soundAlerts = true;
        public bool SoundAlerts
        {
            get => _soundAlerts;
            set { _soundAlerts = value; OnChanged(); SaveUiSettings(); }
        }

        private bool _showExternalIP = true;
        public bool ShowExternalIP
        {
            get => _showExternalIP;
            set
            {
                _showExternalIP = value;
                OnChanged();
                SaveUiSettings();
                _lastIpKey = "";
                RefreshExternalIPIfNeeded();
            }
        }

        // Computed UI helpers
        public string HeroTitle
        {
            get
            {
                if (!DaemonRunning) return "Служба не установлена";
                if (IsBreached) return "Утечка пресечена!";
                if (IsPaused) return "Защита на паузе";
                if (IsGuardActive && !FirewallLive) return IsApplying ? "Применяю правила…" : "Фаервол не работает";
                if (IsGuardActive) return IsVPN ? "Защита включена" : "Туннеля нет · ИИ заблокированы";
                return "Защита выключена";
            }
        }

        public string HeroSubtitle
        {
            get
            {
                if (!DaemonRunning) return "Нажмите кнопку ниже для установки (UAC)";
                if (IsBreached) return $"VPN упал • трафик к ИИ закрыт • заморожено: {FrozenPIDs.Count}";
                if (IsPaused) return $"Осталось: {PauseRemaining / 60:00}:{PauseRemaining % 60:00}";
                if (IsGuardActive && !FirewallLive) return LastError ?? "Правила не загружены в WFP. Нажмите «Проверить защиту».";
                if (IsGuardActive) return $"{CountryName} · маршрут через {CurrentInterface}";
                return "Прямой трафик к ИИ не блокируется";
            }
        }

        public Visibility ExternalIpVisibility => (DaemonRunning && !IsBreached && !IsPaused && IsGuardActive && FirewallLive) ? Visibility.Visible : Visibility.Collapsed;

        public string HeroIconGlyph
        {
            get
            {
                if (!DaemonRunning || IsBreached) return "⚠";
                if (IsPaused) return "⏸";
                if (IsGuardActive && !FirewallLive) return "⚠";
                if (IsGuardActive) return IsVPN ? "🛡" : "🔒";
                return "🛡";
            }
        }

        public Brush HeroAccentColor
        {
            get
            {
                if (!DaemonRunning || IsPaused) return new SolidColorBrush(Color.FromRgb(255, 214, 10));
                if (IsBreached || (IsGuardActive && !FirewallLive)) return new SolidColorBrush(Color.FromRgb(255, 69, 58));
                if (IsGuardActive) return new SolidColorBrush(IsVPN ? Color.FromRgb(48, 209, 88) : Color.FromRgb(255, 159, 10));
                return new SolidColorBrush(Color.FromRgb(160, 160, 166));
            }
        }

        public string MasterButtonText
        {
            get
            {
                if (!DaemonRunning) return IsInstalling ? "Установка службы…" : "Установить службу защиты";
                if (IsBreached) return "Разморозить процессы";
                if (IsPaused) return "Возобновить защиту";
                if (IsGuardActive) return "Выключить защиту";
                return "Включить защиту";
            }
        }

        public Brush MasterButtonBackground
        {
            get
            {
                if (!DaemonRunning) return new SolidColorBrush(Color.FromRgb(255, 214, 10));
                if (IsBreached) return new SolidColorBrush(Color.FromRgb(255, 69, 58));
                if (IsPaused || !IsGuardActive) return new SolidColorBrush(Color.FromRgb(48, 209, 88));
                return new SolidColorBrush(Color.FromArgb(46, 230, 51, 51));
            }
        }

        public Brush MasterButtonForeground
        {
            get
            {
                if (!DaemonRunning) return new SolidColorBrush(Color.FromRgb(25, 25, 25));
                if (IsBreached) return Brushes.White;
                if (IsPaused || !IsGuardActive) return new SolidColorBrush(Color.FromRgb(20, 31, 20));
                return new SolidColorBrush(Color.FromRgb(255, 115, 107));
            }
        }

        public Brush MasterButtonBorder => (DaemonRunning && IsGuardActive && !IsBreached && !IsPaused)
            ? new SolidColorBrush(Color.FromArgb(102, 255, 76, 76))
            : Brushes.Transparent;

        public bool ControlsEnabled => !IsApplying && !IsInstalling;

        public string VpnSegmentText => IsVPN ? "активен" : (TunnelMode == "System Proxy" ? "прокси" : "нет");
        public Brush VpnSegmentColor => new SolidColorBrush(IsVPN ? Colors.White : Color.FromRgb(255, 69, 58));

        public string FirewallSegmentText => FirewallLive ? $"{RuleCount} фильтров" : (IsGuardActive && !IsPaused ? "сбой" : "выкл");
        public Brush FirewallSegmentColor => new SolidColorBrush(FirewallLive ? Colors.White : Color.FromRgb(255, 69, 58));

        public string FreezeSegmentText => FrozenPIDs.Count > 0 ? $"{FrozenPIDs.Count} проц." : (AutoFreezeProcesses ? "готова" : "выкл");

        public string VpnEndpointStatusText => !string.IsNullOrEmpty(CustomVPNHost)
            ? $"VPN-сервер: {CustomVPNHost} • в белом списке"
            : "VPN: авто (нажмите ⚙ чтобы добавить ссылку)";

        public Brush VpnEndpointStatusColor => new SolidColorBrush(!string.IsNullOrEmpty(CustomVPNHost)
            ? Color.FromRgb(48, 209, 88)
            : Color.FromRgb(160, 160, 166));

        public string TunnelHint => (IsGuardActive && !IsPaused && TunnelMode == "System Proxy")
            ? "VPN работает как System Proxy без TUN-адаптера: прямой трафик к ИИ блокируется, но авто-заморозка не сработает. Включите режим TUN в VPN-клиенте."
            : null;

        public Visibility FeedbackVisibility => !string.IsNullOrEmpty(TestFeedback) ? Visibility.Visible : Visibility.Collapsed;
        public Visibility TunnelHintVisibility => (string.IsNullOrEmpty(TestFeedback) && !string.IsNullOrEmpty(TunnelHint)) ? Visibility.Visible : Visibility.Collapsed;
        public Visibility TelemetryVisibility => (string.IsNullOrEmpty(TestFeedback) && string.IsNullOrEmpty(TunnelHint)) ? Visibility.Visible : Visibility.Collapsed;

        public Brush FeedbackColor => new SolidColorBrush(TestSuccess == true ? Color.FromRgb(48, 209, 88) : Color.FromRgb(255, 214, 10));
        public string TelemetrySummary => $"🛡 WFP: {RuleCount} фильтров  •  Процессов ИИ: {ProtectedProcessCount}  •  Обрывов VPN: {PreventedCount}";
        public bool CanResetStats => PreventedCount > 0 && DaemonRunning && !IsApplying;

        public Visibility PauseButtonVisibility => IsGuardActive ? Visibility.Visible : Visibility.Collapsed;
        public string PauseButtonText => IsPaused ? "Возобновить" : "Пауза 15 мин";
        public string TestButtonLabel => IsTesting ? "Проверка..." : "Проверить защиту";

        public Visibility VpnNoticeVisibility => !string.IsNullOrEmpty(VpnNotice) ? Visibility.Visible : Visibility.Collapsed;
        public Brush VpnNoticeColor => new SolidColorBrush(VpnNoticeIsError ? Color.FromRgb(255, 90, 82) : Color.FromRgb(48, 209, 88));
        public Visibility SettingsVpnStatusVisibility => (string.IsNullOrEmpty(VpnNotice) && !string.IsNullOrEmpty(CustomVPNHost)) ? Visibility.Visible : Visibility.Collapsed;
        public string SettingsVpnStatusText => $"Хост: {CustomVPNHost} • IP: {(CustomVPNIPs.Count == 0 ? "не резолвится" : string.Join(", ", CustomVPNIPs))}";

        public string TunnelInfoText =>
            $"Интерфейс: {CurrentInterface}\n" +
            $"Режим: {TunnelMode}\n" +
            $"VPN активен: {(IsVPN ? "Да" : "Нет")}\n" +
            $"Служба: {(!DaemonRunning ? "не установлена" : (IsGuardActive ? "работает" : "спит до включения защиты"))}\n" +
            $"Фильтров WFP: {RuleCount}\n" +
            $"Фаервол фильтрует: {(FirewallLive ? "Да" : "Нет")}";

        public Visibility UninstallPromptVisibility => ConfirmUninstall ? Visibility.Visible : Visibility.Collapsed;
        public Visibility UninstallButtonVisibility => ConfirmUninstall ? Visibility.Collapsed : Visibility.Visible;
        public Visibility UninstallErrorVisibility => !string.IsNullOrEmpty(UninstallError) ? Visibility.Visible : Visibility.Collapsed;

        private void RefreshComputed()
        {
            OnChanged(nameof(HeroTitle));
            OnChanged(nameof(HeroSubtitle));
            OnChanged(nameof(ExternalIpVisibility));
            OnChanged(nameof(HeroIconGlyph));
            OnChanged(nameof(HeroAccentColor));
            OnChanged(nameof(MasterButtonText));
            OnChanged(nameof(MasterButtonBackground));
            OnChanged(nameof(MasterButtonForeground));
            OnChanged(nameof(MasterButtonBorder));
            OnChanged(nameof(ControlsEnabled));
            OnChanged(nameof(VpnSegmentText));
            OnChanged(nameof(VpnSegmentColor));
            OnChanged(nameof(FirewallSegmentText));
            OnChanged(nameof(FirewallSegmentColor));
            OnChanged(nameof(FreezeSegmentText));
            OnChanged(nameof(TunnelHint));
            OnChanged(nameof(FeedbackVisibility));
            OnChanged(nameof(TunnelHintVisibility));
            OnChanged(nameof(TelemetryVisibility));
            OnChanged(nameof(FeedbackColor));
            OnChanged(nameof(TelemetrySummary));
            OnChanged(nameof(CanResetStats));
            OnChanged(nameof(PauseButtonVisibility));
            OnChanged(nameof(PauseButtonText));
            OnChanged(nameof(TunnelInfoText));
        }

        public void RefreshState(bool force = false)
        {
            if (_isPolling) return;
            bool installed = PipeClient.IsDaemonInstalled;
            bool justInstalled = installed && !_wasDaemonInstalled;
            _wasDaemonInstalled = installed;

            if (!force && !justInstalled && !PipeClient.HasLiveState)
            {
                ShowIdle(installed);
                return;
            }

            _isPolling = true;
            Task.Run(() =>
            {
                var resp = PipeClient.Send(new Dictionary<string, object> { { "cmd", "status" } }, timeoutSeconds: 3);
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    _isPolling = false;
                    if (resp?.State != null)
                    {
                        if (!IsApplying) Apply(resp.State);
                    }
                    else
                    {
                        DaemonRunning = installed;
                        FirewallLive = false;
                        RuleCount = 0;
                        IsGuardActive = false;
                    }
                    RefreshExternalIPIfNeeded();
                }));
            });
        }

        private void ShowIdle(bool installed)
        {
            DaemonRunning = installed;
            IsGuardActive = false;
            IsPaused = false;
            IsBreached = false;
            RuleCount = 0;
            FirewallLive = false;
            FrozenPIDs = new List<int>();
            LastError = null;
            UpdateServiceRowFlags();

            if ((DateTime.UtcNow - _lastIdleScan).TotalSeconds < 2.0) return;
            _lastIdleScan = DateTime.UtcNow;

            _isPolling = true;
            Task.Run(() =>
            {
                var route = PipeClient.CheckLocalRoute();
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    _isPolling = false;
                    if (IsApplying) return;
                    CurrentInterface = route.iface;
                    IsVPN = route.isVpn;
                    TunnelMode = route.mode;
                    RefreshExternalIPIfNeeded();
                }));
            });
        }

        private void Apply(RubilnikState st)
        {
            bool wasBreached = IsBreached;
            DaemonRunning = true;
            IsGuardActive = st.IsGuardActive;
            IsPaused = st.IsPaused;
            PauseRemaining = st.PauseRemainingSeconds;
            CurrentInterface = st.CurrentInterface;
            IsVPN = st.IsVPN;
            TunnelMode = st.TunnelMode;
            IsBreached = st.IsBreached;
            FrozenPIDs = st.FrozenPIDs ?? new List<int>();
            PreventedCount = st.PreventedLeakCount;
            RuleCount = st.RuleCount;
            FirewallLive = st.IsFirewallLive && st.LeakProbePassed != false;
            LastError = st.LastError;
            AutoFreezeProcesses = st.AutoFreeze;
            ProtectedProcessCount = st.ProtectedProcesses?.Count ?? 0;

            foreach (var row in ServiceRows)
            {
                row.IsOn = st.EnabledServices.Contains(row.Key);
            }
            UpdateServiceRowFlags();

            CustomVPNHost = st.CustomVPNEndpoint ?? "";
            CustomVPNIPs = st.VpnEndpointIPs ?? new List<string>();
            if (string.IsNullOrEmpty(VpnInputText) && !string.IsNullOrEmpty(CustomVPNHost))
            {
                VpnInputText = CustomVPNHost;
            }

            if (_hasState)
            {
                if (st.IsBreached && !wasBreached)
                {
                    NotificationRequested?.Invoke("⚠️ WinRubilnik: VPN упал",
                        $"Прямой трафик к ИИ закрыт WFP. Заморожено процессов: {FrozenPIDs.Count}.", true);
                }
                else if (!st.IsBreached && wasBreached && st.IsVPN)
                {
                    NotificationRequested?.Invoke("✅ WinRubilnik: туннель восстановлен",
                        "Процессы продолжают работу.", false);
                }
            }
            _hasState = true;
        }

        private void UpdateServiceRowFlags()
        {
            bool prot = IsGuardActive && !IsPaused && FirewallLive;
            foreach (var row in ServiceRows)
            {
                row.IsProtected = prot;
                row.IsBreached = IsBreached;
            }
        }

        private void SendCommand(Dictionary<string, object> cmd, bool quiet = false, int timeout = 30, Action<IPCResponse> done = null)
        {
            IsApplying = true;
            Task.Run(() =>
            {
                var resp = PipeClient.Send(cmd, timeout);
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    IsApplying = false;
                    if (resp?.State != null) Apply(resp.State);
                    if (done != null)
                    {
                        done(resp);
                    }
                    else if (resp != null)
                    {
                        if (!resp.Success || !quiet) ShowFeedback(resp.Message, resp.Success);
                    }
                    else
                    {
                        DaemonRunning = PipeClient.IsDaemonInstalled;
                        ShowFeedback("Служба защиты не отвечает", false);
                    }
                }));
            });
        }

        private async void ShowFeedback(string text, bool success, int seconds = 6)
        {
            int token = ++_feedbackToken;
            TestSuccess = success;
            TestFeedback = text;
            await Task.Delay(seconds * 1000);
            if (_feedbackToken == token)
            {
                TestFeedback = null;
                TestSuccess = null;
            }
        }

        public void ExecuteMasterAction()
        {
            if (!DaemonRunning) { InstallSystemService(); return; }
            if (IsBreached) { SendCommand(new Dictionary<string, object> { { "cmd", "resume" } }); return; }
            if (IsPaused) { TogglePause15(); return; }
            ToggleGuard();
        }

        public void ToggleGuard()
        {
            SendCommand(new Dictionary<string, object> { { "cmd", IsGuardActive ? "disableGuard" : "enableGuard" } });
        }

        public void TogglePause15()
        {
            if (IsPaused)
                SendCommand(new Dictionary<string, object> { { "cmd", "unpause" } });
            else
                SendCommand(new Dictionary<string, object> { { "cmd", "pause" }, { "seconds", 900 } });
        }

        public void ToggleService(string key)
        {
            var row = ServiceRows.FirstOrDefault(r => r.Key == key);
            if (row == null) return;
            row.IsOn = !row.IsOn;
            var active = ServiceRows.Where(r => r.IsOn).Select(r => r.Key).ToList();
            SendCommand(new Dictionary<string, object> { { "cmd", "configure" }, { "services", active } }, quiet: true);
        }

        public void SetAutoFreeze(bool on)
        {
            if (_autoFreezeProcesses == on) return;
            AutoFreezeProcesses = on;
            SendCommand(new Dictionary<string, object> { { "cmd", "configure" }, { "autoFreeze", on } }, quiet: true);
        }

        public void SaveCustomVPN(string endpoint)
        {
            SendCommand(new Dictionary<string, object> { { "cmd", "configure" }, { "customVPNEndpoint", endpoint ?? "" } },
                done: async resp =>
                {
                    bool ok = resp?.Success == true;
                    VpnNoticeIsError = !ok;
                    VpnNotice = resp != null ? (ok ? "✓ " + resp.Message : resp.Message) : "Служба не отвечает";
                    if (ok) VpnInputText = CustomVPNHost;
                    int token = ++_noticeToken;
                    await Task.Delay(6000);
                    if (_noticeToken == token) VpnNotice = null;
                });
        }

        public void ConfirmResetStats()
        {
            var res = MessageBox.Show(
                $"Сейчас перехвачено обрывов: {PreventedCount}. Вернуть прежнее значение будет нельзя.",
                "Обнулить счётчик обрывов VPN?",
                MessageBoxButton.OKCancel,
                MessageBoxImage.Question);
            if (res != MessageBoxResult.OK) return;
            PreventedCount = 0;
            SendCommand(new Dictionary<string, object> { { "cmd", "resetStats" } });
        }

        public void RunSelfTest()
        {
            if (IsTesting) return;
            IsTesting = true;
            TestSuccess = null;
            TestFeedback = "Проверка фильтров WFP и зонд прямого соединения…";
            SendCommand(new Dictionary<string, object> { { "cmd", "selfTest" } }, timeout: 20, done: resp =>
            {
                IsTesting = false;
                if (resp == null)
                {
                    ShowFeedback("Служба не установлена или не отвечает. Нажмите «Установить службу защиты».", false);
                    return;
                }
                var lines = resp.Message.Split('\n');
                string verdict = lines.FirstOrDefault(l => l.Contains("❌") || l.Contains("⚠️"))
                    ?? lines.FirstOrDefault(l => l.Contains("Зонд"))
                    ?? lines.FirstOrDefault() ?? "";
                verdict = verdict.Replace("✓ ", "").Replace("❌ ", "").Replace("⚠️ ", "");
                ShowFeedback(verdict, resp.Success, seconds: 10);
            });
        }

        public void InstallSystemService()
        {
            if (IsInstalling || IsApplying) return;
            IsInstalling = true;
            Task.Run(() =>
            {
                var res = PipeClient.RunCliElevated("--install");
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    IsInstalling = false;
                    switch (res.Status)
                    {
                        case ElevatedStatus.Succeeded:
                            _wasDaemonInstalled = true;
                            DaemonRunning = true;
                            RefreshState(force: true);
                            ShowFeedback("Служба защиты установлена и готова к работе.", true, seconds: 8);
                            break;
                        case ElevatedStatus.Cancelled:
                            ShowFeedback("Установка отменена пользователем.", false, seconds: 5);
                            break;
                        case ElevatedStatus.Failed:
                            ShowFeedback("Ошибка установки: " + res.Message, false, seconds: 10);
                            break;
                    }
                }));
            });
        }

        public void UninstallSystemService()
        {
            if (IsInstalling || IsApplying) return;
            IsInstalling = true;
            UninstallError = null;
            Task.Run(() =>
            {
                var res = PipeClient.RunCliElevated("--uninstall");
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    IsInstalling = false;
                    switch (res.Status)
                    {
                        case ElevatedStatus.Succeeded:
                            DaemonRunning = false;
                            IsGuardActive = false;
                            Application.Current.Shutdown();
                            break;
                        case ElevatedStatus.Cancelled:
                            UninstallError = "Удаление отменено.";
                            break;
                        case ElevatedStatus.Failed:
                            UninstallError = "Ошибка удаления: " + res.Message;
                            break;
                    }
                }));
            });
        }

        private void RefreshExternalIPIfNeeded()
        {
            if (!ShowExternalIP)
            {
                ExternalIP = "IP скрыт";
                CountryName = "проверка IP отключена";
                return;
            }
            string key = $"{CurrentInterface}|{IsVPN}|{IsBreached}";
            if (key == _lastIpKey || (DateTime.UtcNow - _lastIpFetch).TotalSeconds <= 3) return;
            _lastIpKey = key;
            _lastIpFetch = DateTime.UtcNow;

            Task.Run(async () =>
            {
                var info = await PipeClient.FetchPublicIPAsync().ConfigureAwait(false);
                Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
                {
                    ExternalIP = info?.Ip ?? "IP не определён";
                    if (!string.IsNullOrEmpty(info?.CountryName))
                        CountryName = string.IsNullOrEmpty(info.CountryCode) ? info.CountryName : $"{info.CountryCode} · {info.CountryName}";
                    else if (!string.IsNullOrEmpty(info?.CountryCode))
                        CountryName = info.CountryCode;
                    else
                        CountryName = "страна не определена";
                }));
            });
        }

        private void LoadUiSettings()
        {
            try
            {
                if (!File.Exists(UiSettingsPath)) return;
                var d = Json.Deserialize<UiSettings>(File.ReadAllText(UiSettingsPath));
                if (d != null)
                {
                    _soundAlerts = d.SoundAlerts;
                    _showExternalIP = d.ShowExternalIP;
                }
            }
            catch { }
        }

        private void SaveUiSettings()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(UiSettingsPath));
                File.WriteAllText(UiSettingsPath, Json.Serialize(new UiSettings
                {
                    SoundAlerts = _soundAlerts,
                    ShowExternalIP = _showExternalIP
                }));
            }
            catch { }
        }

        private void OnChanged([CallerMemberName] string name = null) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
