using SurecDedektifi.Domain;

namespace SurecDedektifi.Cases;

/// <summary>
/// Vaka dosyası üretici. Süreç telemetrisi tohumlu gürültüyle üretilir; sistem serileri
/// (boş bellek, yük ortalaması, süreç sayısı) ise süreçlerden türetilir. Böylece bir sürecin
/// belleği ile sistemin boş belleği arasındaki ilişki gerçekten veride bulunur, elle yazılmaz.
/// </summary>
public sealed class CaseBuilder
{
    public const int Samples = 120;

    readonly Random _rng;
    readonly List<ProcessRecord> _procs = new();
    readonly List<CaseEvent> _events = new();

    public CaseBuilder(int seed) => _rng = new Random(seed);

    public double Jitter(double amplitude) => (_rng.NextDouble() * 2 - 1) * amplitude;
    public double Uniform(double min, double max) => min + _rng.NextDouble() * (max - min);
    public int Next(int min, int max) => _rng.Next(min, max);

    static double[] Empty() => Enumerable.Repeat(double.NaN, Samples).ToArray();

    static int UidOf(string user) => user switch
    {
        "root" => 0,
        "www-data" => 33,
        "postgres" => 113,
        "jenkins" => 998,
        "report" => 1002,
        "app" => 1001,
        "nobody" => 65534,
        _ => 1000,
    };

    public ProcessRecord Proc(
        int pid, int ppid, string name, string user,
        int start = 0, int? exit = null, bool reaped = true,
        double cpu = 0.4, double rss = 18,
        string? cmd = null, string? exe = null, string cwd = "/",
        int threads = 1, int oom = 0, string[]? files = null, string[]? net = null, bool kernel = false)
    {
        var p = new ProcessRecord
        {
            Pid = pid,
            Ppid = ppid,
            Name = name,
            User = user,
            Uid = UidOf(user),
            Cmdline = cmd ?? (kernel ? $"[{name}]" : name),
            Exe = exe ?? (kernel ? "" : $"/usr/bin/{name}"),
            Cwd = cwd,
            Threads = threads,
            OomScoreAdj = oom,
            OpenFiles = files ?? Array.Empty<string>(),
            Net = net ?? Array.Empty<string>(),
            KernelThread = kernel,
            Start = start,
            ExitAt = exit,
            ReapedAt = exit is null ? null : reaped ? exit : null,
            ExitCode = exit is null ? null : 0,
            Cpu = Empty(),
            Rss = Empty(),
        };
        Fill(p, _ => cpu + Jitter(cpu * 0.45), _ => kernel ? 0 : rss + Jitter(rss * 0.03));
        _procs.Add(p);
        return p;
    }

    /// <summary>Telemetriyi yalnızca sürecin çalıştığı dakikalar için yazar; zombi bellek ve CPU tüketmez.</summary>
    public void Fill(ProcessRecord p, Func<int, double>? cpu = null, Func<int, double>? rss = null)
    {
        for (int t = 0; t < Samples; t++)
        {
            if (p.StateAt(t) != ProcState.Alive) continue;
            if (cpu is not null) p.Cpu[t] = Math.Max(0, Math.Round(cpu(t), 1));
            if (rss is not null) p.Rss[t] = Math.Max(0, Math.Round(rss(t), 1));
        }
    }

    public CaseEvent Event(int minute, string source, string message, int? pid = null, string? tag = null)
    {
        var e = new CaseEvent(_events.Count + 1, minute, source, message, pid, tag ?? $"e{_events.Count + 1}");
        _events.Add(e);
        return e;
    }

    public sealed record Telemetry(List<ProcessRecord> Processes, List<CaseEvent> Events, double[] MemFree, double[] Load, double[] ProcCount);

    /// <param name="memTotal">Toplam bellek (MB).</param>
    /// <param name="baseUsed">Listelenmeyen çekirdek ve önbellek kullanımı (MB).</param>
    /// <param name="hiddenProcs">Kayda alınmamış çekirdek iş parçacığı sayısı.</param>
    public Telemetry Build(double memTotal, double baseUsed, int hiddenProcs)
    {
        var memFree = new double[Samples];
        var load = new double[Samples];
        var count = new double[Samples];
        double prevLoad = 0.4;
        for (int t = 0; t < Samples; t++)
        {
            double rss = 0, cpu = 0;
            int present = 0;
            foreach (var p in _procs)
            {
                var st = p.StateAt(t);
                if (st == ProcState.Absent) continue;
                present++;
                if (st != ProcState.Alive) continue;
                if (!double.IsNaN(p.Rss[t])) rss += p.Rss[t];
                if (!double.IsNaN(p.Cpu[t])) cpu += p.Cpu[t];
            }
            memFree[t] = Math.Round(Math.Max(64 + Jitter(12), memTotal - baseUsed - rss + Jitter(25)), 0);
            // 1 dakikalık yük ortalaması: çalışmaya hazır iş sayısının üstel ortalaması.
            var instant = cpu / 100.0 + 0.2 + Math.Max(0, Jitter(0.15));
            prevLoad = prevLoad + (instant - prevLoad) * 0.63;
            load[t] = Math.Round(prevLoad, 2);
            count[t] = present + hiddenProcs;
        }
        return new Telemetry(_procs, _events.OrderBy(e => e.Minute).ThenBy(e => e.Id).ToList(), memFree, load, count);
    }
}
