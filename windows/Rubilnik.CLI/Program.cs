using Rubilnik.Core;

namespace Rubilnik.CLI;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
        var rest = args.Skip(1).ToArray();

        switch (cmd)
        {
            case "-h":
            case "--help":
            case "help":
                PrintHelp();
                return 0;

            case "status":
                return RunPipe(IPCCommand.Status(), printState: true);

            case "enable":
                return RunPipe(IPCCommand.EnableGuard(), printState: true);

            case "disable":
                return RunPipe(IPCCommand.DisableGuard(), printState: true);

            case "test":
                return RunPipe(IPCCommand.SelfTest(), printState: false);

            case "pause":
                int secs = 900;
                if (rest.Length > 0)
                {
                    if (!int.TryParse(rest[0], out secs) || secs < 5)
                    {
                        Console.Error.WriteLine("Укажите число секунд (минимум 5), например: rubilnik pause 900");
                        return 1;
                    }
                }
                return RunPipe(IPCCommand.Pause(secs), printState: true);

            case "unpause":
                return RunPipe(IPCCommand.Unpause(), printState: true);

            case "services":
                if (rest.Length == 0)
                    return RunPipe(IPCCommand.Status(), printState: true);
                var list = string.Join(",", rest)
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return RunPipe(IPCCommand.SetServices(list), printState: true);

            case "vpn":
                if (rest.Length == 0)
                    return RunPipe(IPCCommand.Status(), printState: true);
                var arg = string.Join(" ", rest);
                return RunPipe(
                    string.Equals(arg, "clear", StringComparison.OrdinalIgnoreCase)
                        ? IPCCommand.SetVPNEndpoint("")
                        : IPCCommand.SetVPNEndpoint(arg),
                    printState: true);

            case "autofreeze":
                if (rest.Length == 0)
                    return RunPipe(IPCCommand.Status(), printState: true);
                var mode = rest[0].ToLowerInvariant();
                if (mode is not ("on" or "off"))
                {
                    Console.Error.WriteLine("Использование: rubilnik autofreeze [on|off]");
                    return 1;
                }
                return RunPipe(IPCCommand.SetAutoFreeze(mode == "on"), printState: true);

            case "freeze":
                return RunPipe(IPCCommand.Freeze(Environment.ProcessId), printState: true);

            case "resume":
                var resp = RubilnikPipeClient.Send(IPCCommand.Resume());
                if (resp is not null)
                {
                    Console.WriteLine(resp.Message);
                    return resp.Success ? 0 : 1;
                }
                ProcessManager.Shared.RestoreFrozenRecord(RubilnikPaths.FrozenStatePath);
                var count = ProcessManager.Shared.ThawAll();
                Console.WriteLine($"Разморожено локально (без службы): {count}");
                return 0;

            case "processes":
                var procs = ProcessManager.Shared.ScanProtectedProcesses(sparing: Environment.ProcessId);
                if (procs.Count == 0)
                {
                    Console.WriteLine("Активных процессов ИИ не найдено.");
                    return 0;
                }
                foreach (var p in procs)
                    Console.WriteLine($"{p.Pid,7}  [{p.Category,-8}] {(p.IsFrozen ? "FROZEN " : "")}{p.Name}");
                return 0;

            default:
                Console.Error.WriteLine($"Неизвестная команда: {cmd}. Справка: rubilnik --help");
                return 1;
        }
    }

    private static int RunPipe(IPCCommand command, bool printState)
    {
        var resp = RubilnikPipeClient.Send(command, timeoutMs: 25000);
        if (resp is null)
        {
            Console.Error.WriteLine("Служба RubilnikService не отвечает. Запустите приложение и нажмите «Установить службу защиты».");
            return 1;
        }
        if (!string.IsNullOrWhiteSpace(resp.Message) && resp.Message != "ok")
            Console.WriteLine(resp.Message);

        if (printState && resp.State is { } s)
        {
            Console.WriteLine($"Защита: {(s.IsGuardActive ? (s.IsPaused ? $"пауза ({s.PauseRemainingSeconds} с)" : "ВКЛ") : "ВЫКЛ")}");
            Console.WriteLine($"Маршрут: {s.CurrentInterface} ({s.TunnelMode}, VPN: {(s.IsVPN ? "Да" : "Нет")})");
            Console.WriteLine($"WFP-фильтры: {s.FirewallRuleCount} ({s.AttachMode})");
            Console.WriteLine($"Сервисы: {string.Join(", ", s.EnabledServices)}");
            Console.WriteLine($"VPN-сервер: {(string.IsNullOrEmpty(s.CustomVPNEndpoint) ? "авто" : $"{s.CustomVPNEndpoint} ({string.Join(", ", s.VpnEndpointIPs)})")}");
            Console.WriteLine($"Авто-заморозка: {(s.AutoFreeze ? "вкл" : "выкл")} | Процессов ИИ: {s.ProtectedProcesses.Count} | Заморожено: {s.FrozenPIDs.Count}");
        }
        return resp.Success ? 0 : 1;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            Rubilnik — VPN Kill Switch для ИИ-инструментов (Windows)
            Команды:
              rubilnik status                состояние защиты, маршрут, процессы
              rubilnik enable                включить фаервол WFP
              rubilnik disable               выключить и снять фильтры WFP
              rubilnik test                  самопроверка прямого обхода
              rubilnik pause [секунды]       снять защиту на время (по умолчанию 900)
              rubilnik unpause               досрочно вернуть защиту
              rubilnik services [список]     выбрать сервисы (Claude,Cursor,ChatGPT,Gemini,Copilot,Other)
              rubilnik vpn [ссылка|clear]    VPN-сервер в белом списке
              rubilnik autofreeze [on|off]   заморозка процессов при обрыве VPN
              rubilnik freeze                заморозить процессы ИИ вручную
              rubilnik resume                разморозить процессы ИИ
              rubilnik processes             список найденных процессов ИИ
            """);
    }
}
