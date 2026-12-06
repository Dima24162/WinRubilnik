using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace RubilnikApp
{
    public class ProcessInfoItem
    {
        public int Pid { get; set; }
        public int Ppid { get; set; }
        public string Name { get; set; } = "";
        public bool IsFrozen { get; set; }
        public string Category { get; set; } = "AI";
    }

    public class RubilnikState
    {
        public bool IsGuardActive { get; set; }
        public bool IsPaused { get; set; }
        public int PauseRemainingSeconds { get; set; }
        public string CurrentInterface { get; set; } = "unknown";
        public bool IsVPN { get; set; }
        public string TunnelMode { get; set; } = "None";
        public bool IsBreached { get; set; }
        public List<int> FrozenPIDs { get; set; } = new List<int>();
        public List<ProcessInfoItem> ProtectedProcesses { get; set; } = new List<ProcessInfoItem>();
        public int PreventedLeakCount { get; set; }
        public int RuleCount { get; set; }
        public string AttachMode { get; set; } = "none";
        public bool? LeakProbePassed { get; set; }
        public List<string> EnabledServices { get; set; } = new List<string> { "Claude", "Cursor", "ChatGPT" };
        public bool AutoFreeze { get; set; } = true;
        public string CustomVPNEndpoint { get; set; }
        public List<string> VpnEndpointIPs { get; set; } = new List<string>();
        public string LastError { get; set; }

        public bool IsFirewallLive => IsGuardActive && !IsPaused && RuleCount > 0 && AttachMode != "none";
    }

    public class IPCResponse
    {
        public bool Success { get; set; }
        public string Message { get; set; } = "";
        public RubilnikState State { get; set; }
    }

    public class GeoIPInfo
    {
        public string Ip { get; set; } = "";
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
    }

    public enum ElevatedStatus
    {
        Succeeded,
        Cancelled,
        Failed
    }

    public class ElevatedResult
    {
        public ElevatedStatus Status { get; set; }
        public string Message { get; set; } = "";
    }

    public static class PipeClient
    {
        public const string PipeName = "PleaseForbesWinRubilnik";
        public const string ServiceName = "WinRubilnikService";

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };
        private static readonly HttpClient Http = new HttpClient();

        public static string ProgramDataDir => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WinRubilnik");

        public static string PidMarkerPath => Path.Combine(ProgramDataDir, "winrubilnik.pid");
        public static string GuardMarkerPath => Path.Combine(ProgramDataDir, "winrubilnik.guard");

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        [DllImport("iphlpapi.dll")]
        private static extern int GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);

        public static bool IsDaemonInstalled
        {
            get
            {
                try
                {
                    return ServiceController.GetServices().Any(s =>
                        string.Equals(s.ServiceName, ServiceName, StringComparison.OrdinalIgnoreCase));
                }
                catch
                {
                    return false;
                }
            }
        }

        public static bool IsDaemonAwake
        {
            get
            {
                try
                {
                    if (!File.Exists(PidMarkerPath)) return false;
                    var text = File.ReadAllText(PidMarkerPath).Trim();
                    if (!int.TryParse(text, out int pid) || pid <= 4) return false;
                    using (var p = Process.GetProcessById(pid))
                    {
                        return !p.HasExited;
                    }
                }
                catch
                {
                    return false;
                }
            }
        }

        public static bool IsGuardMarkerValidForCurrentBoot
        {
            get
            {
                try
                {
                    if (!File.Exists(GuardMarkerPath)) return false;
                    var text = File.ReadAllText(GuardMarkerPath).Trim();
                    if (!long.TryParse(text, out long storedBoot) || storedBoot <= 0) return false;
                    long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    long upSec = (long)(GetTickCount64() / 1000UL);
                    long curBoot = nowSec - upSec;
                    return Math.Abs(curBoot - storedBoot) < 15;
                }
                catch
                {
                    return false;
                }
            }
        }

        public static bool HasLiveState => IsDaemonAwake || IsGuardMarkerValidForCurrentBoot;

        private static bool EnsureServiceStarted(int waitMs = 4000)
        {
            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        sc.Start();
                    }
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(waitMs));
                    return sc.Status == ServiceControllerStatus.Running;
                }
            }
            catch
            {
                return false;
            }
        }

        public static IPCResponse Send(Dictionary<string, object> command, int timeoutSeconds = 30)
        {
            var resp = SendOnce(command, timeoutSeconds);
            if (resp != null) return resp;

            if (IsDaemonInstalled && EnsureServiceStarted(4000))
            {
                Thread.Sleep(150);
                resp = SendOnce(command, timeoutSeconds);
                if (resp != null) return resp;
            }

            Thread.Sleep(250);
            return SendOnce(command, timeoutSeconds);
        }

        private static IPCResponse SendOnce(Dictionary<string, object> command, int timeoutSeconds)
        {
            try
            {
                using (var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.None))
                {
                    client.Connect(Math.Min(timeoutSeconds * 1000, 1500));
                    string payload = Json.Serialize(command) + "\n";
                    byte[] bytes = Encoding.UTF8.GetBytes(payload);
                    client.Write(bytes, 0, bytes.Length);
                    client.Flush();

                    using (var reader = new StreamReader(client, Encoding.UTF8, false, 16384, true))
                    {
                        string line = reader.ReadLine();
                        if (string.IsNullOrWhiteSpace(line)) return null;
                        var dict = Json.Deserialize<Dictionary<string, object>>(line);
                        return ParseResponse(dict);
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        private static IPCResponse ParseResponse(Dictionary<string, object> d)
        {
            if (d == null) return null;
            var resp = new IPCResponse
            {
                Success = GetBool(d, "success"),
                Message = GetString(d, "message")
            };
            if (d.TryGetValue("state", out object stObj) && stObj is Dictionary<string, object> st)
            {
                resp.State = ParseState(st);
            }
            return resp;
        }

        private static RubilnikState ParseState(Dictionary<string, object> d)
        {
            var s = new RubilnikState
            {
                IsGuardActive = GetBool(d, "isGuardActive"),
                IsPaused = GetBool(d, "isPaused"),
                PauseRemainingSeconds = GetInt(d, "pauseRemainingSeconds"),
                CurrentInterface = GetString(d, "currentInterface", "unknown"),
                IsVPN = GetBool(d, "isVPN"),
                TunnelMode = GetString(d, "tunnelMode", "None"),
                IsBreached = GetBool(d, "isBreached"),
                PreventedLeakCount = GetInt(d, "preventedLeakCount"),
                RuleCount = GetInt(d, "ruleCount"),
                AttachMode = GetString(d, "attachMode", "none"),
                AutoFreeze = GetBool(d, "autoFreeze", true),
                CustomVPNEndpoint = d.TryGetValue("customVPNEndpoint", out var ep) ? ep as string : null,
                LastError = d.TryGetValue("lastError", out var le) ? le as string : null
            };
            if (d.TryGetValue("leakProbePassed", out var lp) && lp is bool b) s.LeakProbePassed = b;
            s.FrozenPIDs = GetIntList(d, "frozenPIDs");
            s.EnabledServices = GetStringList(d, "enabledServices");
            s.VpnEndpointIPs = GetStringList(d, "vpnEndpointIPs");

            if (d.TryGetValue("protectedProcesses", out var ppObj) && ppObj is System.Collections.ArrayList arr)
            {
                foreach (var item in arr)
                {
                    if (item is Dictionary<string, object> pd)
                    {
                        s.ProtectedProcesses.Add(new ProcessInfoItem
                        {
                            Pid = GetInt(pd, "pid"),
                            Ppid = GetInt(pd, "ppid"),
                            Name = GetString(pd, "name"),
                            IsFrozen = GetBool(pd, "isFrozen"),
                            Category = GetString(pd, "category", "AI")
                        });
                    }
                }
            }
            return s;
        }

        private static bool GetBool(Dictionary<string, object> d, string k, bool def = false)
            => d.TryGetValue(k, out var v) && v is bool b ? b : def;

        private static int GetInt(Dictionary<string, object> d, string k, int def = 0)
            => d.TryGetValue(k, out var v) && v != null ? Convert.ToInt32(v) : def;

        private static string GetString(Dictionary<string, object> d, string k, string def = "")
            => d.TryGetValue(k, out var v) && v is string s ? s : def;

        private static List<int> GetIntList(Dictionary<string, object> d, string k)
        {
            var list = new List<int>();
            if (d.TryGetValue(k, out var v) && v is System.Collections.ArrayList arr)
            {
                foreach (var item in arr) list.Add(Convert.ToInt32(item));
            }
            return list;
        }

        private static List<string> GetStringList(Dictionary<string, object> d, string k)
        {
            var list = new List<string>();
            if (d.TryGetValue(k, out var v) && v is System.Collections.ArrayList arr)
            {
                foreach (var item in arr)
                {
                    if (item is string s) list.Add(s);
                }
            }
            return list;
        }

        public static (string iface, bool isVpn, string mode) CheckLocalRoute()
        {
            try
            {
                uint dest = BitConverter.ToUInt32(IPAddress.Parse("160.79.104.10").GetAddressBytes(), 0);
                if (GetBestInterface(dest, out uint ifIndex) != 0)
                    return ("unknown", false, "None");

                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        int nicIndex = -1;
                        try
                        {
                            var v4 = nic.GetIPProperties()?.GetIPv4Properties();
                            if (v4 != null) nicIndex = v4.Index;
                        }
                        catch { }

                        if (nicIndex < 0)
                        {
                            try
                            {
                                var v6 = nic.GetIPProperties()?.GetIPv6Properties();
                                if (v6 != null) nicIndex = v6.Index;
                            }
                            catch { }
                        }

                        if (nicIndex == (int)ifIndex)
                        {
                            bool isTunnel = IsTunnelAdapter(nic.NetworkInterfaceType, nic.Name, nic.Description);
                            if (isTunnel) return (nic.Name, true, "TUN");
                            return (nic.Name, false, IsSystemProxyActive() ? "System Proxy" : "None");
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return ("unknown", false, "None");
        }

        private static bool IsTunnelAdapter(NetworkInterfaceType type, string name, string desc)
        {
            string combined = ((name ?? "") + " " + (desc ?? "")).ToLowerInvariant();
            string[] ignored = { "teredo", "isatap", "6to4", "ip-https", "loopback", "hyper-v", "vethernet", "vmware", "virtualbox", "wsl", "docker", "bluetooth" };
            if (ignored.Any(x => combined.Contains(x))) return false;
            if (type == NetworkInterfaceType.Tunnel || type == NetworkInterfaceType.Ppp) return true;
            string nameLower = (name ?? "").ToLowerInvariant();
            if (nameLower.StartsWith("tun") || nameLower.StartsWith("utun") || nameLower.StartsWith("tap")) return true;
            string[] vpnMarkers = {
                "happ", "xray", "tun2proxy", "sing-box", "sing-tun", "singbox",
                "wintun", "wireguard", "tap-windows", "openvpn", "amnezia",
                "tailscale", "cloudflarewarp", "warp", "mullvad", "protonvpn",
                "outline", "nekobox", "nekoray", "hiddify", "v2ray", "clash",
                "anyconnect", "fortissl", "fortinet", "globalprotect", "juniper",
                "utun", "tun0", "tun1", "wan miniport", "tunnel", "vpn"
            };
            return vpnMarkers.Any(x => combined.Contains(x));
        }

        private static bool IsSystemProxyActive()
        {
            try
            {
                using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                {
                    if (key == null) return false;
                    object enabled = key.GetValue("ProxyEnable");
                    if (enabled is int val && val != 0) return true;
                    object pac = key.GetValue("AutoConfigURL");
                    if (pac is string s && !string.IsNullOrWhiteSpace(s)) return true;
                }
            }
            catch { }
            return false;
        }

        public static async Task<GeoIPInfo> FetchPublicIPAsync()
        {
            try
            {
                using (var cts = new CancellationTokenSource(3500))
                {
                    var req = new HttpRequestMessage(HttpMethod.Get, "https://ipapi.co/json/");
                    req.Headers.TryAddWithoutValidation("User-Agent", "curl/8.4.0");
                    var resp = await Http.SendAsync(req, cts.Token).ConfigureAwait(false);
                    if (resp.IsSuccessStatusCode)
                    {
                        string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                        var d = Json.Deserialize<Dictionary<string, object>>(body);
                        if (d != null && d.TryGetValue("ip", out var ipObj) && ipObj is string ip)
                        {
                            return new GeoIPInfo
                            {
                                Ip = ip,
                                CountryCode = d.TryGetValue("country_code", out var cc) ? cc as string : null,
                                CountryName = d.TryGetValue("country_name", out var cn) ? cn as string : null
                            };
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (var cts = new CancellationTokenSource(2500))
                {
                    string ip = (await Http.GetStringAsync("https://api.ipify.org").ConfigureAwait(false)).Trim();
                    if (!string.IsNullOrEmpty(ip) && ip.Length < 46)
                    {
                        return new GeoIPInfo { Ip = ip };
                    }
                }
            }
            catch { }

            return null;
        }

        public static ElevatedResult RunCliElevated(string flag)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string cliLocal = Path.Combine(baseDir, "winrubilnik-cli.exe");
            string cliInstalled = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WinRubilnik", "winrubilnik-cli.exe");
            string targetCli = File.Exists(cliLocal) ? cliLocal : cliInstalled;

            if (!File.Exists(targetCli))
            {
                return new ElevatedResult
                {
                    Status = ElevatedStatus.Failed,
                    Message = "Рядом с приложением не найден winrubilnik-cli.exe"
                };
            }

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = targetCli,
                    Arguments = flag,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var proc = Process.Start(psi))
                {
                    if (proc == null)
                    {
                        return new ElevatedResult { Status = ElevatedStatus.Failed, Message = "Не удалось запустить установщик" };
                    }
                    proc.WaitForExit(60000);
                    if (proc.ExitCode == 0)
                    {
                        return new ElevatedResult { Status = ElevatedStatus.Succeeded, Message = "Успешно" };
                    }
                    return new ElevatedResult
                    {
                        Status = ElevatedStatus.Failed,
                        Message = $"Ошибка (код {proc.ExitCode})"
                    };
                }
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                return new ElevatedResult { Status = ElevatedStatus.Cancelled, Message = "Отменено пользователем" };
            }
            catch (Exception ex)
            {
                return new ElevatedResult { Status = ElevatedStatus.Failed, Message = ex.Message };
            }
        }
    }
}
