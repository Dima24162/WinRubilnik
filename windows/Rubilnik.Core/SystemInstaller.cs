using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;

namespace Rubilnik.Core;

public enum PrivilegedInstallStatus
{
    Succeeded,
    Cancelled,
    Failed
}

public sealed record PrivilegedInstallResult(PrivilegedInstallStatus Status, string? Message = null);

public static class SystemInstaller
{
    public static bool IsServiceInstalled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{RubilnikPaths.ServiceName}");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsRunningAsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string QuoteCmd(string value) =>
        "\"" + value.Replace("\"", "\\\"") + "\"";

    public static string BuildInstallScript(string sourceDir, string installDir)
    {
        var svcExe = Path.Combine(installDir, "RubilnikService.exe");
        var lines = new List<string>
        {
            "@echo off",
            "setlocal",
            $"sc stop {RubilnikPaths.ServiceName} >nul 2>&1",
            $"sc delete {RubilnikPaths.ServiceName} >nul 2>&1",
            "timeout /t 1 /nobreak >nul",
            $"if not exist {QuoteCmd(installDir)} mkdir {QuoteCmd(installDir)}",
            $"copy /Y {QuoteCmd(Path.Combine(sourceDir, "RubilnikService.exe"))} {QuoteCmd(installDir)} >nul",
            $"copy /Y {QuoteCmd(Path.Combine(sourceDir, "rubilnik.exe"))} {QuoteCmd(installDir)} >nul",
            $"if exist {QuoteCmd(Path.Combine(sourceDir, "Rubilnik.exe"))} copy /Y {QuoteCmd(Path.Combine(sourceDir, "Rubilnik.exe"))} {QuoteCmd(installDir)} >nul",
            $"sc create {RubilnikPaths.ServiceName} binPath= {QuoteCmd(svcExe)} start= auto DisplayName= \"Rubilnik AI VPN Kill Switch\"",
            $"sc description {RubilnikPaths.ServiceName} \"Blocks direct AI traffic outside VPN tunnel and freezes AI processes on drop.\"",
            $"sc start {RubilnikPaths.ServiceName}"
        };
        return string.Join("\r\n", lines) + "\r\n";
    }

    public static string BuildUninstallScript(string installDir, string programDataDir, bool removeInstallDir)
    {
        var cliExe = Path.Combine(installDir, "rubilnik.exe");
        var lines = new List<string>
        {
            "@echo off",
            "setlocal",
            $"if exist {QuoteCmd(cliExe)} {QuoteCmd(cliExe)} disable >nul 2>&1",
            $"if exist {QuoteCmd(cliExe)} {QuoteCmd(cliExe)} resume >nul 2>&1",
            $"sc stop {RubilnikPaths.ServiceName} >nul 2>&1",
            $"sc delete {RubilnikPaths.ServiceName} >nul 2>&1",
            "timeout /t 1 /nobreak >nul",
            $"if exist {QuoteCmd(programDataDir)} rmdir /S /Q {QuoteCmd(programDataDir)}"
        };
        if (removeInstallDir)
        {
            lines.Add($"if exist {QuoteCmd(installDir)} rmdir /S /Q {QuoteCmd(installDir)}");
        }
        return string.Join("\r\n", lines) + "\r\n";
    }

    public static PrivilegedInstallResult InstallFromCurrentDirectory()
    {
        var baseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var svcSource = Path.Combine(baseDir, "RubilnikService.exe");
        var cliSource = Path.Combine(baseDir, "rubilnik.exe");
        if (!File.Exists(svcSource) || !File.Exists(cliSource))
            return new(PrivilegedInstallStatus.Failed, "В папке приложения не найдены RubilnikService.exe и rubilnik.exe.");

        var script = BuildInstallScript(baseDir, RubilnikPaths.ProgramFilesDir);
        return RunElevatedBatch(script);
    }

    public static PrivilegedInstallResult Uninstall(bool removeInstallDir = true)
    {
        var script = BuildUninstallScript(RubilnikPaths.ProgramFilesDir, RubilnikPaths.ProgramDataDir, removeInstallDir);
        return RunElevatedBatch(script);
    }

    private static PrivilegedInstallResult RunElevatedBatch(string scriptContent)
    {
        if (!OperatingSystem.IsWindows())
            return new(PrivilegedInstallStatus.Failed, "Установка службы поддерживается только на Windows.");

        var tempBat = Path.Combine(Path.GetTempPath(), $"rubilnik-admin-{Guid.NewGuid():N}.cmd");
        try
        {
            File.WriteAllText(tempBat, scriptContent);
            var psi = new ProcessStartInfo("cmd.exe", $"/c {QuoteCmd(tempBat)}")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using var proc = Process.Start(psi);
            if (proc is null)
                return new(PrivilegedInstallStatus.Failed, "Не удалось запустить запрос прав администратора (UAC).");
            proc.WaitForExit();
            return proc.ExitCode == 0
                ? new(PrivilegedInstallStatus.Succeeded)
                : new(PrivilegedInstallStatus.Failed, $"Скрипт завершился с кодом {proc.ExitCode}.");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) // ERROR_CANCELLED
        {
            return new(PrivilegedInstallStatus.Cancelled, "Отменено пользователем.");
        }
        catch (Exception ex)
        {
            return new(PrivilegedInstallStatus.Failed, ex.Message);
        }
        finally
        {
            try { if (File.Exists(tempBat)) File.Delete(tempBat); } catch { }
        }
    }
}
