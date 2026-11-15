using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Rubilnik.Core;

public sealed record ProcessMatcher(
    string Category,
    string[] PathSegments,
    string[] Executables);

public sealed record RawProcessEntry(int Pid, int Ppid, string ExePath);

public sealed class ProcessManager
{
    public static readonly ProcessManager Shared = new();

    public static readonly ProcessMatcher[] Matchers =
    [
        new("Claude", ["claude", "anthropic"], ["claude.exe"]),
        new("Cursor", ["cursor"], ["cursor.exe", "cursor-agent.exe", "cursor-server.exe"]),
        new("ChatGPT", ["chatgpt", "openai codex"], ["chatgpt.exe", "codex.exe"]),
        new("Gemini", ["antigravity", "gemini"], ["antigravity.exe", "agy.exe", "gemini.exe"]),
        new("Copilot", ["github copilot"], ["copilot.exe", "copilot-language-server.exe"]),
        new("Other", ["perplexity"], ["perplexity.exe", "aider.exe", "goose.exe"])
    ];

    private static readonly HashSet<string> OwnExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "rubilnik.exe", "rubilnikservice.exe"
    };

    private static readonly HashSet<string> NonPropagatedExecutables = new(OwnExecutables, StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "windowsterminal.exe",
        "conhost.exe", "bash.exe", "sh.exe", "zsh.exe", "wsl.exe", "git.exe"
    };

    private readonly object _gate = new();
    private readonly HashSet<int> _currentlyFrozen = [];
    private string? _persistencePath;

    public static string? CategoryForExecutablePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var normalized = path.Replace('\\', '/').ToLowerInvariant();
        var parts = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return null;
        var file = parts[^1];
        if (OwnExecutables.Contains(file)) return null;

        foreach (var matcher in Matchers)
        {
            if (matcher.Executables.Contains(file, StringComparer.OrdinalIgnoreCase))
                return matcher.Category;
            // Match app install folders (e.g. AppData\Local\Programs\cursor\Cursor.exe or Program Files\Claude\...)
            // Only inspect typical install parent segments to avoid catching "claude-projects\build\server.exe".
            if (parts.Length >= 2)
            {
                var parent = parts[^2];
                if (matcher.PathSegments.Contains(parent, StringComparer.OrdinalIgnoreCase))
                    return matcher.Category;
            }
        }
        return null;
    }

    public void RestoreFrozenRecord(string path)
    {
        lock (_gate)
        {
            _persistencePath = path;
            if (!File.Exists(path)) return;
            try
            {
                var json = File.ReadAllText(path);
                var pids = JsonSerializer.Deserialize<List<int>>(json) ?? [];
                foreach (var pid in pids) _currentlyFrozen.Add(pid);
            }
            catch { }
        }
    }

    private void SaveFrozenRecordLocked()
    {
        if (string.IsNullOrEmpty(_persistencePath)) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_persistencePath)!);
            if (_currentlyFrozen.Count == 0)
            {
                if (File.Exists(_persistencePath)) File.Delete(_persistencePath);
            }
            else
            {
                File.WriteAllText(_persistencePath, JsonSerializer.Serialize(_currentlyFrozen.OrderBy(p => p).ToList()));
            }
        }
        catch { }
    }

    public List<ProcessInfoItem> ScanProtectedProcesses(ISet<string>? categories = null, int? sparing = null)
    {
        var all = SnapshotProcesses();
        HashSet<int> frozenSnapshot;
        lock (_gate) frozenSnapshot = new HashSet<int>(_currentlyFrozen);
        return CollectProtectedProcesses(all, categories, sparing, frozenSnapshot, Environment.ProcessId);
    }

    public static List<ProcessInfoItem> CollectProtectedProcesses(
        Dictionary<int, RawProcessEntry> all,
        ISet<string>? categories = null,
        int? sparing = null,
        ISet<int>? frozenPids = null,
        int currentPid = -1)
    {
        var collected = new Dictionary<int, string>();
        var queue = new Queue<int>();

        foreach (var (pid, info) in all)
        {
            var cat = CategoryForExecutablePath(info.ExePath);
            if (cat is null) continue;
            if (categories is not null && !categories.Contains(cat)) continue;
            collected[pid] = cat;
            queue.Enqueue(pid);
        }

        var children = new Dictionary<int, List<int>>();
        foreach (var (pid, info) in all)
        {
            if (pid == currentPid) continue;
            if (!children.TryGetValue(info.Ppid, out var list))
            {
                list = [];
                children[info.Ppid] = list;
            }
            list.Add(pid);
        }

        while (queue.Count > 0)
        {
            var parent = queue.Dequeue();
            if (!children.TryGetValue(parent, out var kids)) continue;
            var parentCat = collected[parent];
            foreach (var child in kids)
            {
                if (collected.ContainsKey(child)) continue;
                var file = Path.GetFileName(all[child].ExePath);
                if (NonPropagatedExecutables.Contains(file)) continue;
                collected[child] = parentCat;
                queue.Enqueue(child);
            }
        }

        if (sparing is int skipPid)
        {
            int cur = skipPid;
            var visited = new HashSet<int>();
            while (cur > 1 && visited.Add(cur) && all.TryGetValue(cur, out var entry))
            {
                collected.Remove(cur);
                cur = entry.Ppid;
            }
        }

        var frozen = frozenPids ?? new HashSet<int>();
        return collected
            .Select(kv => new ProcessInfoItem
            {
                Pid = kv.Key,
                Ppid = all[kv.Key].Ppid,
                Name = Path.GetFileNameWithoutExtension(all[kv.Key].ExePath),
                IsFrozen = frozen.Contains(kv.Key),
                Category = kv.Value
            })
            .OrderBy(p => p.Category, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Pid)
            .ToList();
    }

    public List<int> Freeze(IEnumerable<ProcessInfoItem> items)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var newlyFrozen = new List<int>();
        lock (_gate)
        {
            foreach (var item in items)
            {
                if (_currentlyFrozen.Contains(item.Pid)) continue;
                if (SuspendOrResumeProcess(item.Pid, suspend: true))
                {
                    _currentlyFrozen.Add(item.Pid);
                    newlyFrozen.Add(item.Pid);
                }
            }
            SaveFrozenRecordLocked();
        }
        return newlyFrozen;
    }

    public int ThawAll()
    {
        if (!OperatingSystem.IsWindows()) return 0;
        lock (_gate)
        {
            int count = 0;
            foreach (var pid in _currentlyFrozen.ToList())
            {
                if (SuspendOrResumeProcess(pid, suspend: false))
                    count++;
                _currentlyFrozen.Remove(pid);
            }
            SaveFrozenRecordLocked();
            return count;
        }
    }

    public List<int> FrozenPids
    {
        get { lock (_gate) return _currentlyFrozen.OrderBy(p => p).ToList(); }
    }

    private static Dictionary<int, RawProcessEntry> SnapshotProcesses()
    {
        var map = new Dictionary<int, RawProcessEntry>();
        if (!OperatingSystem.IsWindows()) return map;

        IntPtr snap = CreateToolhelp32Snapshot(0x00000002, 0); // TH32CS_SNAPPROCESS
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;
        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (Process32FirstW(snap, ref entry))
            {
                do
                {
                    int pid = (int)entry.th32ProcessID;
                    int ppid = (int)entry.th32ParentProcessID;
                    var path = TryQueryFullPath(pid) ?? entry.szExeFile ?? "";
                    map[pid] = new RawProcessEntry(pid, ppid, path);
                } while (Process32NextW(snap, ref entry));
            }
        }
        finally
        {
            CloseHandle(snap);
        }
        return map;
    }

    private static string? TryQueryFullPath(int pid)
    {
        if (pid <= 4) return null;
        IntPtr handle = OpenProcess(0x1000, false, (uint)pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            return QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static bool SuspendOrResumeProcess(int pid, bool suspend)
    {
        IntPtr handle = OpenProcess(0x0800, false, (uint)pid); // PROCESS_SUSPEND_RESUME
        if (handle == IntPtr.Zero) return false;
        try
        {
            int ntStatus = suspend ? NtSuspendProcess(handle) : NtResumeProcess(handle);
            return ntStatus == 0;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr processHandle);
}
