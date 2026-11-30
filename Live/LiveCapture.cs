using System.Diagnostics;
using System.Runtime.InteropServices;
using SurecDedektifi.Domain;

namespace SurecDedektifi.Live;

/// <summary>
/// Bu makinenin gerçek süreç tablosundan kısa bir adli kayıt alır.
/// Windows'ta ebeveyn pid'i CreateToolhelp32Snapshot (kernel32) ile, Linux'ta /proc/[pid]/stat'tan okunur.
/// CPU yüzdesi, iki örnek arasındaki TotalProcessorTime farkından hesaplanır.
/// </summary>
public static class LiveCapture
{
    const int Samples = 10;
    const int IntervalMs = 500;

    sealed record RawProc(int Pid, int Ppid, string Name, int Threads);

    public static async Task<CaseFile> CaptureAsync(CancellationToken ct)
    {
        var started = DateTime.Now;
        var table = ReadTable();
        var cpuTime = new Dictionary<int, TimeSpan>();
        var cpu = new Dictionary<int, double[]>();
        var rss = new Dictionary<int, double[]>();
        var firstSeen = new Dictionary<int, int>();
        var lastSeen = new Dictionary<int, int>();
        var handles = new Dictionary<int, Process>();
        var memFree = new double[Samples];
        var load = new double[Samples];
        var count = new double[Samples];
        var sw = Stopwatch.StartNew();
        TimeSpan prevWall = TimeSpan.Zero;

        try
        {
            for (int s = 0; s < Samples; s++)
            {
                var wall = sw.Elapsed;
                var dt = (wall - prevWall).TotalMilliseconds;
                prevWall = wall;
                double totalCpu = 0;
                var now = ReadTable();
                foreach (var r in now.Values)
                {
                    table.TryAdd(r.Pid, r);
                    firstSeen.TryAdd(r.Pid, s);
                    lastSeen[r.Pid] = s;
                    if (!cpu.ContainsKey(r.Pid))
                    {
                        cpu[r.Pid] = Enumerable.Repeat(double.NaN, Samples).ToArray();
                        rss[r.Pid] = Enumerable.Repeat(double.NaN, Samples).ToArray();
                    }
                    try
                    {
                        if (!handles.TryGetValue(r.Pid, out var proc)) handles[r.Pid] = proc = Process.GetProcessById(r.Pid);
                        proc.Refresh();
                        rss[r.Pid][s] = Math.Round(proc.WorkingSet64 / 1048576.0, 1);
                        var t = proc.TotalProcessorTime;
                        if (cpuTime.TryGetValue(r.Pid, out var prev) && dt > 0)
                        {
                            var pct = (t - prev).TotalMilliseconds / dt * 100;
                            cpu[r.Pid][s] = Math.Round(Math.Max(0, pct), 1);
                            totalCpu += pct;
                        }
                        else if (s == 0) cpu[r.Pid][s] = 0;
                        cpuTime[r.Pid] = t;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException or NotSupportedException)
                    {
                        // Erişim izni olmayan sistem süreçleri: yalnızca soy bilgisi kullanılır.
                    }
                }
                memFree[s] = Math.Round(AvailableMemoryMb(), 0);
                load[s] = Math.Round(totalCpu / 100, 2);
                count[s] = now.Count;
                if (s < Samples - 1) await Task.Delay(IntervalMs, ct);
            }
        }
        finally
        {
            foreach (var h in handles.Values) h.Dispose();
        }

        // Modül yolu (MainModule) yüzlerce süreç için saniyeler sürdüğünden canlı kayıtta okunmaz.
        var processes = table.Values.Select(r =>
        {
            int first = firstSeen.GetValueOrDefault(r.Pid, 0);
            int last = lastSeen.GetValueOrDefault(r.Pid, Samples - 1);
            return new ProcessRecord
            {
                Pid = r.Pid,
                Ppid = r.Ppid == r.Pid ? 0 : r.Ppid,
                Name = r.Name,
                User = "yerel",
                Cmdline = r.Name,
                Exe = "",
                Threads = r.Threads,
                KernelThread = r.Pid is 0 or 4 && OperatingSystem.IsWindows(),
                Start = first,
                ExitAt = last < Samples - 1 ? last + 1 : null,
                ReapedAt = last < Samples - 1 ? last + 1 : null,
                Cpu = cpu.GetValueOrDefault(r.Pid) ?? Enumerable.Repeat(double.NaN, Samples).ToArray(),
                Rss = rss.GetValueOrDefault(r.Pid) ?? Enumerable.Repeat(double.NaN, Samples).ToArray(),
            };
        }).ToList();

        // Ebeveyni artık var olmayan süreçler kök sayılır. Windows pid'leri yeniden kullandığı için
        // ebeveyn zinciri döngüye girebilir; döngüyü kapatan kenar kesilir.
        var byPid = processes.ToDictionary(p => p.Pid);
        foreach (var p in processes)
            if (!byPid.ContainsKey(p.Ppid) || p.Ppid == p.Pid) p.Ppid = -1;
        foreach (var p in processes)
        {
            var seen = new HashSet<int> { p.Pid };
            var cur = p;
            while (cur.Ppid > 0 && byPid.TryGetValue(cur.Ppid, out var parent))
            {
                if (!seen.Add(parent.Pid)) { cur.Ppid = -1; break; }
                cur = parent;
            }
        }

        var mem = TotalMemoryMb();
        return new CaseFile
        {
            Id = "canli", Code = $"CANLI-{started:HHmmss}", Title = "Canlı Sistem Kaydı",
            Host = Environment.MachineName,
            Os = $"{RuntimeInformation.OSDescription} · {Environment.ProcessorCount} mantıksal işlemci",
            Brief = $"Bu kayıt, {started:HH:mm:ss}'de bu bilgisayarın gerçek süreç tablosundan {Samples} örnek ({Samples * IntervalMs / 1000.0:0.#} saniye) alınarak oluşturuldu. " +
                    "Çözüm anahtarı yoktur; analiz araçlarıyla sisteminizi inceleyebilirsiniz, ancak hüküm puanlanmaz.",
            ReportedBy = "Araştırmacı (canlı kayıt)",
            Symptoms = new[] { $"{processes.Count} süreç kaydedildi", "Ebeveyn bilgisi: " + (OperatingSystem.IsWindows() ? "Toolhelp32 anlık görüntüsü" : "/proc/[pid]/stat") },
            Difficulty = "Serbest",
            IsLive = true,
            Clock0 = TimeOnly.FromDateTime(started),
            SampleSeconds = IntervalMs / 1000.0,
            Samples = Samples,
            Processes = processes,
            Events = new List<CaseEvent> { new(1, 0, "dedektif", "Canlı kayıt başlatıldı", null, "capture-start") },
            MemTotalMb = mem,
            Cores = Environment.ProcessorCount,
            MemFree = memFree,
            Load = load,
            ProcCount = count,
        };
    }

    static Dictionary<int, RawProc> ReadTable()
    {
        if (OperatingSystem.IsWindows()) return Toolhelp.Snapshot();
        if (OperatingSystem.IsLinux()) return ProcFs();
        return Process.GetProcesses().ToDictionary(p => p.Id, p => new RawProc(p.Id, 0, p.ProcessName, 1));
    }

    static Dictionary<int, RawProc> ProcFs()
    {
        var result = new Dictionary<int, RawProc>();
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
            try
            {
                // Biçim: pid (comm) state ppid ... ; comm boşluk içerebilir, son ')' karakterine göre bölünür.
                var stat = File.ReadAllText(Path.Combine(dir, "stat"));
                int open = stat.IndexOf('('), close = stat.LastIndexOf(')');
                var name = stat[(open + 1)..close];
                var rest = stat[(close + 2)..].Split(' ');
                int ppid = int.Parse(rest[1]);
                int threads = int.Parse(rest[17]);
                result[pid] = new RawProc(pid, ppid, name, threads);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (FormatException) { }
        }
        return result;
    }

    static double TotalMemoryMb() => GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1048576.0;

    static double AvailableMemoryMb()
    {
        if (OperatingSystem.IsWindows() && Toolhelp.GlobalMemory(out var avail, out _)) return avail / 1048576.0;
        if (OperatingSystem.IsLinux())
        {
            var line = File.ReadLines("/proc/meminfo").FirstOrDefault(l => l.StartsWith("MemAvailable"));
            if (line is not null && double.TryParse(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1], out var kb)) return kb / 1024;
        }
        return double.NaN;
    }

    /// <summary>kernel32 Toolhelp API'si: süreç tablosunun tutarlı bir anlık görüntüsü (pid, ebeveyn pid, iş parçacığı sayısı).</summary>
    static class Toolhelp
    {
        const uint TH32CS_SNAPPROCESS = 0x00000002;
        static readonly IntPtr InvalidHandle = new(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct PROCESSENTRY32W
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

        [StructLayout(LayoutKind.Sequential)]
        struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        public static Dictionary<int, RawProc> Snapshot()
        {
            var result = new Dictionary<int, RawProc>();
            var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == InvalidHandle) return result;
            try
            {
                var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
                if (!Process32FirstW(snap, ref entry)) return result;
                do
                {
                    var name = entry.szExeFile.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? entry.szExeFile[..^4] : entry.szExeFile;
                    result[(int)entry.th32ProcessID] = new RawProc((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, name, (int)entry.cntThreads);
                }
                while (Process32NextW(snap, ref entry));
            }
            finally
            {
                CloseHandle(snap);
            }
            return result;
        }

        public static bool GlobalMemory(out double available, out double total)
        {
            var status = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (!GlobalMemoryStatusEx(ref status)) { available = total = 0; return false; }
            available = status.ullAvailPhys;
            total = status.ullTotalPhys;
            return true;
        }
    }
}
