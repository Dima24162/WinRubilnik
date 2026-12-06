using System;
using System.Drawing;
using System.Media;
using System.Threading;
using System.Windows;
using Forms = System.Windows.Forms;

namespace RubilnikApp
{
    public partial class App : Application
    {
        private Mutex _singleInstanceMutex;
        private Forms.NotifyIcon _trayIcon;
        private MainWindow _window;
        private RubilnikViewModel _vm;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            bool createdNew;
            _singleInstanceMutex = new Mutex(true, @"Local\WinRubilnikAppSingleInstance", out createdNew);
            if (!createdNew)
            {
                MessageBox.Show("WinRubilnik уже запущен (проверьте значок в области уведомлений).", "WinRubilnik",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown();
                return;
            }

            _vm = new RubilnikViewModel();
            _vm.NotificationRequested += OnNotificationRequested;

            _window = new MainWindow(_vm);
            SetupTrayIcon();
            _window.Show();
        }

        private void SetupTrayIcon()
        {
            Icon appIcon = SystemIcons.Shield;
            try
            {
                var streamInfo = GetResourceStream(new Uri("pack://application:,,,/Rubilnik.ico"));
                if (streamInfo != null)
                {
                    appIcon = new Icon(streamInfo.Stream);
                }
            }
            catch { }

            var menu = new Forms.ContextMenuStrip();
            var showItem = new Forms.ToolStripMenuItem("Показать / скрыть окно");
            showItem.Click += (s, a) => ToggleWindow();
            var toggleGuardItem = new Forms.ToolStripMenuItem("Включить / выключить защиту");
            toggleGuardItem.Click += (s, a) =>
            {
                if (_vm.DaemonRunning) _vm.ToggleGuard();
            };
            var exitItem = new Forms.ToolStripMenuItem("Выход");
            exitItem.Click += (s, a) => Shutdown();

            menu.Items.Add(showItem);
            menu.Items.Add(toggleGuardItem);
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add(exitItem);

            _trayIcon = new Forms.NotifyIcon
            {
                Icon = appIcon,
                Text = "WinRubilnik — Anti-Leak Killswitch",
                Visible = true,
                ContextMenuStrip = menu
            };
            _trayIcon.MouseClick += (s, a) =>
            {
                if (a.Button == Forms.MouseButtons.Left) ToggleWindow();
            };
        }

        private void ToggleWindow()
        {
            if (_window == null) return;
            if (_window.IsVisible)
            {
                _window.Hide();
            }
            else
            {
                _window.Show();
                _window.WindowState = WindowState.Normal;
                _window.Activate();
            }
        }

        private void OnNotificationRequested(string title, string body, bool isAlert)
        {
            if (_trayIcon != null)
            {
                _trayIcon.ShowBalloonTip(5000, title, body,
                    isAlert ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
            }
            if (_vm.SoundAlerts)
            {
                if (isAlert) SystemSounds.Exclamation.Play();
                else SystemSounds.Asterisk.Play();
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
            _singleInstanceMutex?.Dispose();
            base.OnExit(e);
        }
    }
}
