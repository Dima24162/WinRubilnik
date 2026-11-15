using System.ComponentModel;
using System.Windows;

namespace Rubilnik.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();
    private bool _forceClose;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
    }

    public void ForceClose()
    {
        _forceClose = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_forceClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => _vm.IsSettingsOpen = true;
    private void CloseSettings_Click(object sender, RoutedEventArgs e) => _vm.IsSettingsOpen = false;
    private void Exit_Click(object sender, RoutedEventArgs e) => ((App)System.Windows.Application.Current).ExitApp();
    private async void MasterAction_Click(object sender, RoutedEventArgs e) => await _vm.ExecuteMasterActionAsync();
    private async void Pause_Click(object sender, RoutedEventArgs e) => await _vm.TogglePauseAsync();
    private async void SelfTest_Click(object sender, RoutedEventArgs e) => await _vm.RunSelfTestAsync();
    private void Telegram_Click(object sender, RoutedEventArgs e) => MainViewModel.OpenTelegram();
    private async void SaveVpn_Click(object sender, RoutedEventArgs e) => await _vm.SaveVpnEndpointAsync();
    private async void AutoFreeze_Click(object sender, RoutedEventArgs e) => await _vm.ToggleAutoFreezeAsync();
    private void AskUninstall_Click(object sender, RoutedEventArgs e) => _vm.ConfirmUninstall = true;
    private void CancelUninstall_Click(object sender, RoutedEventArgs e) => _vm.ConfirmUninstall = false;
    private async void ConfirmUninstall_Click(object sender, RoutedEventArgs e)
    {
        _vm.ConfirmUninstall = false;
        await _vm.UninstallServiceAsync();
    }

    private async void ToggleServiceRow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: ServiceRowModel row })
            await _vm.ToggleServiceRowAsync(row);
    }
}
