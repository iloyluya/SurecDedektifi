using System.Globalization;
using System.Text.RegularExpressions;
using SurecDedektifi.Domain;

namespace SurecDedektifi.Forensics;

public sealed record Indicator(int Pid, string Name, string Signal, string Detail, double Score, string Tool, string? Metric);

/// <summary>
/// Sistem geneli ön tarama. Her süreç için ucuz göstergeler hesaplar ve en dikkat çekici olanları
/// "ipucu" olarak sıralar. Tarama bir hüküm vermez: meşru ama gürültülü süreçler de listeye girer;
/// hangisinin olayı açıkladığına araştırmacı ayrıntılı analizle karar verir.
/// </summary>
public sealed class AnomalyScanner
{
    static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");
    static readonly Regex KernelLike = new(@"^(kworker|ksoftirqd|kthreadd|migration|rcu_|kswapd)", RegexOptions.Compiled);

    readonly ProcessIndex _ix;

    public AnomalyScanner(ProcessIndex ix) => _ix = ix;

    public List<Indicator> Scan(int limit = 8)
    {
        var c = _ix.Case;
        var found = new List<Indicator>();
        int minLife = c.SampleSeconds >= 60 ? 3 : 2;

        foreach (var p in c.Processes)
        {
            if (p.KernelThread) continue;
            var (idx, rss) = SeriesMath.Valid(p.Rss);
            if (idx.Length < minLife) continue;
            var cpu = SeriesMath.Valid(p.Cpu).Values;

            if (rss.Length >= 8)
            {
                var fit = SeriesMath.Regress(idx.Select(i => (double)i).ToArray(), rss);
                var growth = fit.Slope * (idx[^1] - idx[0]);
                if (fit.R2 > 0.7 && growth > Math.Max(60, 0.3 * SeriesMath.Mean(rss)))
                    found.Add(new(p.Pid, p.Name, "Bellek sürekli artıyor", $"{growth.ToString("N0", Tr)} MB artış, R² {fit.R2.ToString("N2", Tr)}", 60 + Math.Min(30, growth / 100), "trend", "rss"));
            }

            var maxRss = rss.Max();
            if (maxRss > c.MemTotalMb * 0.12)
                found.Add(new(p.Pid, p.Name, "Büyük bellek kullanıcısı", $"en fazla {maxRss.ToString("N0", Tr)} MB", 35 + maxRss / c.MemTotalMb * 40, "trend", "rss"));

            if (cpu.Length > 0)
            {
                var maxCpu = cpu.Max();
                var run = SeriesMath.LongestRun(p.Cpu, 80);
                if (run.Length >= (c.SampleSeconds >= 60 ? 20 : c.Samples / 2))
                    found.Add(new(p.Pid, p.Name, "Uzun süreli yüksek CPU", $"{run.Length} örnek boyunca %80 üstü", 55 + Math.Min(30, run.Length / 3.0), "sustained", "cpu"));
                else if (maxCpu >= 60)
                    found.Add(new(p.Pid, p.Name, "CPU sıçraması", $"en fazla %{maxCpu.ToString("N0", Tr)}", 40 + Math.Min(25, maxCpu / 10), "zscore", "cpu"));
            }

            var kids = _ix.Children(p.Pid);
            if (kids.Count >= 6)
            {
                var desc = _ix.Descendants(p.Pid);
                if (desc.Count >= 6 && IsFanoutOrigin(p, desc.Count))
                    found.Add(new(p.Pid, p.Name, "Çok sayıda alt süreç", $"{desc.Count} alt süreç, {kids.Count} doğrudan çocuk", 45 + Math.Min(40, desc.Count / 25.0), "fanout", null));

                var zombies = kids.Count(k => k.ExitAt is not null && k.ReapedAt is null);
                if (zombies >= 10)
                    found.Add(new(p.Pid, p.Name, "Toplanmamış çocuklar", $"{zombies} çocuk <defunct> durumda", 50 + Math.Min(35, zombies / 40.0), "children", null));
            }
            else
            {
                var desc = _ix.Descendants(p.Pid);
                if (desc.Count >= 30 && IsFanoutOrigin(p, desc.Count))
                    found.Add(new(p.Pid, p.Name, "Çok sayıda alt süreç", $"{desc.Count} alt süreç", 45 + Math.Min(40, desc.Count / 25.0), "fanout", null));
            }

            if (KernelLike.IsMatch(p.Name) && !p.KernelThread)
                found.Add(new(p.Pid, p.Name, "Ad ile soy uyuşmuyor", "çekirdek iş parçacığı adı, kullanıcı alanı süreci", 70, "lineage", null));

            if (p.OriginalPpid is not null)
                found.Add(new(p.Pid, p.Name, "Yetim süreç", "asıl ebeveyni öldü, init'e devredildi", 30, "lineage", null));
        }

        return Collapse(found, limit);
    }

    /// <summary>
    /// Çoğalmanın kaynağı mı? Torunların çoğu tek bir çocuğun altındaysa (systemd → java → ... gibi)
    /// çoğalma bu süreçten değil o çocuktan gelir. Aynı adlı ebeveynin kopyası da kaynak sayılmaz.
    /// </summary>
    bool IsFanoutOrigin(ProcessRecord p, int descendants)
    {
        // init ve kthreadd tanım gereği çok çocukludur; ipucu değildir.
        if (p.Pid <= 2 && !_ix.Case.IsLive) return false;
        var parent = _ix.Case.Find(p.Ppid);
        if (parent is not null && parent.Name == p.Name) return false;
        var largestBranch = _ix.Children(p.Pid).Select(ch => 1 + _ix.Descendants(ch.Pid).Count).DefaultIfEmpty(0).Max();
        return largestBranch < 0.8 * descendants;
    }

    static List<Indicator> Collapse(List<Indicator> found, int limit)
    {
        // Aynı ada ve sinyale sahip tekrarlar (ör. her cron çalıştırmasındaki ffmpeg) tek satıra iner.
        return found
            .GroupBy(f => (f.Name, f.Signal))
            .Select(g => g.OrderByDescending(x => x.Score).First() with
            {
                Detail = g.Count() > 1 ? $"{g.OrderByDescending(x => x.Score).First().Detail} · {g.Count()} benzer süreç" : g.First().Detail,
            })
            .OrderByDescending(f => f.Score)
            .Take(limit)
            .ToList();
    }
}
