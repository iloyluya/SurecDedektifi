using SurecDedektifi.Domain;

namespace SurecDedektifi.Forensics;

/// <summary>
/// Vakanın süreç ağacı dizini: pid → çocuklar, soy yolu ve türetilmiş seriler
/// (doğrudan çocuk sayısı, zombi çocuk sayısı, canlı torun sayısı). Sonuçlar önbelleğe alınır.
/// </summary>
public sealed class ProcessIndex
{
    public CaseFile Case { get; }
    readonly Dictionary<int, List<ProcessRecord>> _children = new();
    readonly Dictionary<string, double[]> _cache = new();
    readonly object _gate = new();

    public static readonly string[] ProcessMetrics = { "cpu", "rss", "children", "zombies", "descendants" };
    public static readonly string[] SystemMetrics = { "memfree", "load", "proccount" };

    public ProcessIndex(CaseFile c)
    {
        Case = c;
        foreach (var p in c.Processes)
        {
            if (p.Ppid == p.Pid) continue;
            if (!_children.TryGetValue(p.Ppid, out var list)) _children[p.Ppid] = list = new List<ProcessRecord>();
            list.Add(p);
        }
    }

    public int Samples => Case.Samples;

    public ProcessRecord Get(int pid) => Case.Find(pid) ?? throw new KeyNotFoundException($"pid {pid} bu vakada yok.");

    public IReadOnlyList<ProcessRecord> Children(int pid) =>
        _children.TryGetValue(pid, out var l) ? l : (IReadOnlyList<ProcessRecord>)Array.Empty<ProcessRecord>();

    public IEnumerable<ProcessRecord> Roots() =>
        Case.Processes.Where(p => p.Ppid < 0 || p.Ppid == p.Pid || Case.Find(p.Ppid) is null);

    /// <summary>Yinelemeli (yığın tabanlı) alt ağaç gezintisi; derin fork zincirlerinde özyineleme taşmasını önler.</summary>
    public List<ProcessRecord> Descendants(int pid)
    {
        var result = new List<ProcessRecord>();
        var seen = new HashSet<int> { pid };
        var stack = new Stack<ProcessRecord>(Children(pid));
        while (stack.Count > 0)
        {
            var p = stack.Pop();
            if (!seen.Add(p.Pid)) continue;
            result.Add(p);
            foreach (var c in Children(p.Pid)) stack.Push(c);
        }
        return result;
    }

    public List<ProcessRecord> Lineage(int pid)
    {
        var path = new List<ProcessRecord>();
        var seen = new HashSet<int>();
        var cur = Case.Find(pid);
        while (cur is not null && seen.Add(cur.Pid))
        {
            path.Add(cur);
            cur = cur.Ppid < 0 ? null : Case.Find(cur.Ppid);
        }
        path.Reverse();
        return path;
    }

    public int DepthOf(int pid) => Lineage(pid).Count - 1;

    public bool IsDescendant(int pid, int ancestor) => Lineage(pid).Any(p => p.Pid == ancestor && p.Pid != pid);

    public double[] Series(int pid, string metric)
    {
        lock (_gate)
        {
            var key = $"{pid}:{metric}";
            if (_cache.TryGetValue(key, out var hit)) return hit;
            var p = Get(pid);
            var s = metric switch
            {
                "cpu" => p.Cpu,
                "rss" => p.Rss,
                "children" => Count(Children(pid), st => st != ProcState.Absent, p),
                "zombies" => Count(Children(pid), st => st == ProcState.Zombie, p),
                "descendants" => Count(Descendants(pid), st => st != ProcState.Absent, p),
                _ => throw new ArgumentException($"Bilinmeyen süreç metriği: {metric}"),
            };
            _cache[key] = s;
            return s;
        }
    }

    double[] Count(IEnumerable<ProcessRecord> set, Func<ProcState, bool> pred, ProcessRecord owner)
    {
        var r = new double[Samples];
        var list = set as IReadOnlyCollection<ProcessRecord> ?? set.ToList();
        for (int t = 0; t < Samples; t++)
        {
            if (owner.StateAt(t) == ProcState.Absent) { r[t] = double.NaN; continue; }
            int n = 0;
            foreach (var c in list) if (pred(c.StateAt(t))) n++;
            r[t] = n;
        }
        return r;
    }

    public double[] SystemSeries(string metric) => metric switch
    {
        "memfree" => Case.MemFree,
        "load" => Case.Load,
        "proccount" => Case.ProcCount,
        _ => throw new ArgumentException($"Bilinmeyen sistem metriği: {metric}"),
    };

    /// <summary>
    /// "Komut ailesi": aynı ada ve aynı adlı ebeveyne sahip süreçlerin (ör. her 15 dakikada bir
    /// cron'un başlattığı ffmpeg) toplam serisi. Kısa ömürlü işlerin tekrar örüntüsünü görünür kılar.
    /// </summary>
    public (double[] Series, int Members) Family(int pid, string metric)
    {
        var p = Get(pid);
        var parentName = Case.Find(p.Ppid)?.Name;
        var members = Case.Processes.Where(x => x.Name == p.Name && Case.Find(x.Ppid)?.Name == parentName).ToList();
        var r = new double[Samples];
        foreach (var m in members)
        {
            var s = metric == "cpu" ? m.Cpu : m.Rss;
            for (int t = 0; t < Samples; t++) if (SeriesMath.Has(s[t])) r[t] += s[t];
        }
        return (r, members.Count);
    }

    public static string MetricLabel(string metric) => metric switch
    {
        "cpu" => "CPU (% çekirdek)",
        "rss" => "Bellek RSS (MB)",
        "children" => "Doğrudan çocuk sayısı",
        "zombies" => "Zombi çocuk sayısı",
        "descendants" => "Canlı alt süreç (soy) sayısı",
        "memfree" => "Sistem boş bellek (MB)",
        "load" => "Yük ortalaması (1 dk)",
        "proccount" => "Sistem süreç sayısı",
        _ => metric,
    };

    public static string Unit(string metric) => metric switch
    {
        "cpu" => "%",
        "rss" or "memfree" => "MB",
        "load" => "",
        _ => "",
    };
}
