using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace RubilnikApp
{
    public partial class MainWindow : Window
    {
        private readonly RubilnikViewModel _vm;

        public MainWindow(RubilnikViewModel vm)
        {
            InitializeComponent();
            _vm = vm;
            DataContext = _vm;
        }

        private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.ChangedButton == MouseButton.Left) DragMove();
        }

        private void HideWindow_Click(object sender, RoutedEventArgs e) => Hide();
        private void OpenSettings_Click(object sender, RoutedEventArgs e)
        {
            _vm.VpnInputText = _vm.CustomVPNHost;
            _vm.IsSettingsScreen = true;
        }

        private void BackToMain_Click(object sender, RoutedEventArgs e)
        {
            _vm.ConfirmUninstall = false;
            _vm.IsSettingsScreen = false;
        }

        private void QuitApp_Click(object sender, RoutedEventArgs e) => Application.Current.Shutdown();
        private void MasterButton_Click(object sender, RoutedEventArgs e) => _vm.ExecuteMasterAction();

        private void ServiceRow_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string key)
            {
                _vm.ToggleService(key);
            }
        }

        private void ResetStats_Click(object sender, RoutedEventArgs e)
        {
            if (_vm.CanResetStats) _vm.ConfirmResetStats();
        }

        private void Pause_Click(object sender, RoutedEventArgs e) => _vm.TogglePause15();
        private void SelfTest_Click(object sender, RoutedEventArgs e) => _vm.RunSelfTest();
        private void Telegram_Click(object sender, RoutedEventArgs e)
        {
            try { Process.Start(new ProcessStartInfo("https://t.me/pleaseforbes_brandbot") { UseShellExecute = true }); }
            catch { }
        }

        private void ApplyVpn_Click(object sender, RoutedEventArgs e) => _vm.SaveCustomVPN(_vm.VpnInputText);

        private void AutoFreeze_Click(object sender, RoutedEventArgs e)
        {
            if (sender is CheckBox cb)
            {
                _vm.SetAutoFreeze(cb.IsChecked == true);
            }
        }

        private void AskUninstall_Click(object sender, RoutedEventArgs e) => _vm.ConfirmUninstall = true;
        private void CancelUninstall_Click(object sender, RoutedEventArgs e) => _vm.ConfirmUninstall = false;
        private void ConfirmUninstall_Click(object sender, RoutedEventArgs e)
        {
            _vm.ConfirmUninstall = false;
            _vm.UninstallSystemService();
        }
    }
}
