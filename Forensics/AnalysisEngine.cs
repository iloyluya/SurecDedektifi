using System.Globalization;
using System.Text.RegularExpressions;
using SurecDedektifi.Domain;

namespace SurecDedektifi.Forensics;

public sealed record Figure(string Label, string Value);

public sealed record ChartData(
    string Metric, string Label, string Unit, double?[] Series,
    double?[]? Fit, int[] Marks, int? Change, int[]? Band,
    string? CompareMetric, string? CompareLabel, double?[]? Compare);

public sealed record AnalysisResult(
    string Id, string Tool, string ToolName, int Pid, string ProcessName, string? Metric, string? SystemMetric,
    string Title, string Finding, bool Significant, Figure[] Figures, ChartData? Chart, string[] Lines,
    string EvidenceKey, DateTime At);

public sealed record AnalysisRequest(string Tool, int Pid, string? Metric, string? SystemMetric);

/// <summary>
/// Adli analiz araçları. Her araç bir bulgu metni, sayısal göstergeler, isteğe bağlı grafik verisi
/// ve sonucun delil olarak kaydedilebilmesi için kararlı bir anahtar üretir
/// (ör. "trend:2214:rss", "lineage:6620"). Araçlar vaka çözümünü bilmez; yalnızca veriye bakar.
/// </summary>
public sealed class AnalysisEngine
{
    static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");
    static readonly Regex KernelLike = new(@"^(kworker|ksoftirqd|kthreadd|migration|rcu_|kswapd|watchdog|kcompactd)|^\[.*\]$", RegexOptions.Compiled);
    static readonly HashSet<string> WebServers = new() { "nginx", "php-fpm", "apache2", "httpd", "node", "w3wp" };
    static readonly HashSet<string> Shells = new() { "sh", "bash", "dash", "curl", "wget", "python3", "perl", "nc" };
    static readonly int[] SuspiciousPorts = { 3333, 4444, 5555, 7777, 14444, 45700 };

    public static readonly IReadOnlyDictionary<string, string> ToolNames = new Dictionary<string, string>
    {
        ["trend"] = "Eğilim (doğrusal regresyon)",
        ["zscore"] = "Z-skor sapma taraması",
        ["changepoint"] = "Değişim noktası",
        ["sustained"] = "Süreklilik",
        ["corr"] = "Korelasyon",
        ["lineage"] = "Soy incelemesi",
        ["fanout"] = "Çoğalma analizi",
        ["children"] = "Çocuk süreç durumu",
        ["attrs"] = "Öznitelik incelemesi",
    };

    readonly ProcessIndex _ix;
    CaseFile C => _ix.Case;

    public AnalysisEngine(ProcessIndex ix) => _ix = ix;

    static string N(double v, int d = 1) => v.ToString($"N{d}", Tr);

    /// <summary>Birimli değer: yüzde Türkçe yazımla önde (%4,0), diğer birimler sonda (220 MB).</summary>
    static string V(double v, string unit, int d = 1) => unit switch
    {
        "%" => $"%{N(v, d)}",
        "" => N(v, d),
        _ => $"{N(v, d)} {unit}",
    };

    string Clock(int i) => C.ClockAt(i);

    /// <summary>Örnek başına değişimi dakika başına çevirir (canlı kayıtta örnekler yarım saniyedir).</summary>
    string RateUnit => C.SampleSeconds >= 60 ? "dk" : "sn";
    double PerRateUnit(double perSample) => C.SampleSeconds >= 60 ? perSample * (60 / C.SampleSeconds) : perSample / C.SampleSeconds;

    static double MinAbs(string metric) => metric switch
    {
        "rss" or "memfree" => 40,
        "cpu" => 10,
        "load" => 0.5,
        _ => 8,
    };

    public AnalysisResult Run(string id, AnalysisRequest r)
    {
        var p = _ix.Get(r.Pid);
        var metric = r.Metric ?? "cpu";
        if (r.Tool is "trend" or "zscore" or "changepoint" or "sustained" or "corr" && !ProcessIndex.ProcessMetrics.Contains(metric))
            throw new ArgumentException($"Bu araç için geçersiz metrik: {metric}");

        return r.Tool switch
        {
            "trend" => Trend(id, p, metric),
            "zscore" => ZScore(id, p, metric),
            "changepoint" => ChangePoint(id, p, metric),
            "sustained" => Sustained(id, p, metric),
            "corr" => Correlate(id, p, metric, r.SystemMetric ?? "memfree"),
            "lineage" => Lineage(id, p),
            "fanout" => Fanout(id, p),
            "children" => ChildState(id, p),
            "attrs" => Attributes(id, p),
            _ => throw new ArgumentException($"Bilinmeyen araç: {r.Tool}"),
        };
    }

    AnalysisResult Result(string id, string tool, ProcessRecord p, string? metric, string title, string finding, bool sig,
                          Figure[] figures, ChartData? chart, string[]? lines, string key, string? sys = null) =>
        new(id, tool, ToolNames[tool], p.Pid, p.Name, metric, sys, title, finding, sig, figures, chart, lines ?? Array.Empty<string>(), key, DateTime.UtcNow);

    ChartData Chart(string metric, double[] s, double[]? fit = null, int[]? marks = null, int? change = null, int[]? band = null) =>
        new(metric, ProcessIndex.MetricLabel(metric), ProcessIndex.Unit(metric), SeriesMath.ToNullable(s),
            fit is null ? null : SeriesMath.ToNullable(fit), marks ?? Array.Empty<int>(), change, band, null, null, null);

    // ------------------------------------------------------------------ eğilim

    AnalysisResult Trend(string id, ProcessRecord p, string metric)
    {
        var s = _ix.Series(p.Pid, metric);
        var (idx, v) = SeriesMath.Valid(s);
        var title = $"{p.Name}[{p.Pid}] · {ProcessIndex.MetricLabel(metric)} eğilimi";
        if (v.Length < 5)
            return Result(id, "trend", p, metric, title, "Eğilim hesaplamak için yeterli örnek yok.", false, Array.Empty<Figure>(), Chart(metric, s), null, $"trend:{p.Pid}:{metric}");

        var fit = SeriesMath.Regress(idx.Select(i => (double)i).ToArray(), v);
        var total = fit.Slope * (idx[^1] - idx[0]);
        var mean = SeriesMath.Mean(v);
        bool sig = fit.R2 >= 0.8 && Math.Abs(total) >= Math.Max(0.25 * Math.Abs(mean), MinAbs(metric));
        var unit = ProcessIndex.Unit(metric);
        var rate = PerRateUnit(fit.Slope);

        string finding;
        if (sig)
        {
            finding = $"{ProcessIndex.MetricLabel(metric)} {Clock(idx[0])}–{Clock(idx[^1])} arasında sabit bir hızla {(fit.Slope > 0 ? "artıyor" : "azalıyor")}: " +
                      $"{V(rate, unit, 2)}/{RateUnit}, R² = {N(fit.R2, 3)}. Toplam değişim {V(total, unit, 0)}.";
            if (metric == "rss" && fit.Slope > 0)
                finding += " Gürültü düşük ve artış kesintisiz; bellek ayrılıyor ama hiç geri verilmiyor.";
        }
        else
        {
            finding = fit.R2 < 0.8
                ? $"Belirgin bir doğrusal eğilim yok (R² = {N(fit.R2, 2)}). Değerler ortalama {V(mean, unit, 1)} çevresinde dalgalanıyor."
                : $"Eğilim istatistiksel olarak düzgün ama büyüklüğü önemsiz ({V(total, unit, 1)}).";
        }

        var fitLine = new double[s.Length];
        for (int i = 0; i < s.Length; i++)
            fitLine[i] = i >= idx[0] && i <= idx[^1] ? fit.Intercept + fit.Slope * i : double.NaN;

        return Result(id, "trend", p, metric, title, finding, sig,
            new[]
            {
                new Figure("Eğim", $"{V(rate, unit, 2)}/{RateUnit}"),
                new Figure("R²", N(fit.R2, 3)),
                new Figure("Toplam değişim", $"{V(total, unit, 0)}"),
                new Figure("Ortalama", $"{V(mean, unit, 1)}"),
            },
            Chart(metric, s, fitLine), null, $"trend:{p.Pid}:{metric}");
    }

    // ------------------------------------------------------------------ z-skor

    AnalysisResult ZScore(string id, ProcessRecord p, string metric)
    {
        var own = _ix.Series(p.Pid, metric);
        var lifetime = own.Count(SeriesMath.Has);
        var family = metric is "cpu" or "rss" ? _ix.Family(p.Pid, metric) : (own, 1);
        // Kısa ömürlü ya da tekrar eden işler tüm zaman çizelgesinde (yokken 0) değerlendirilir.
        bool timeline = family.Item2 > 1 || lifetime < 15;
        var s = timeline ? (family.Item2 > 1 ? family.Item1 : own.Select(x => SeriesMath.Has(x) ? x : 0).ToArray()) : own;
        var (_, v) = SeriesMath.Valid(s);
        var mean = SeriesMath.Mean(v);
        int window = Math.Clamp(v.Length / 6, 4, 10);
        var floor = (metric == "cpu" ? 5 : metric == "rss" ? 20 : 1) + 0.05 * Math.Abs(mean);
        var hits = SeriesMath.RollingZ(s, window, 3, floor);
        var period = timeline ? SeriesMath.Periodicity(s, 3, 40) : null;
        bool sig = hits.Count > 0;

        var parts = new List<string>();
        if (family.Item2 > 1) parts.Add($"Seri, aynı komutun ({p.Name}) {family.Item2} ayrı çalıştırmasının toplamıdır.");
        if (sig)
        {
            var first = hits[0];
            parts.Add($"{hits.Count} örnekte belirgin sapma (|z| ≥ 3). İlki {Clock(first.Index)}'de, z = {N(first.Z, 1)}.");
        }
        else
        {
            parts.Add("Kayan pencereye göre belirgin bir sapma yok; davranış kendi geçmişiyle tutarlı.");
        }
        if (period is { } per)
            parts.Add($"Seri yaklaşık {per.Lag} {(C.SampleSeconds >= 60 ? "dakikada" : "örnekte")} bir tekrarlanıyor (otokorelasyon {N(per.Acf, 2)}). Bu, zamanlanmış bir işin örüntüsüdür.");

        return Result(id, "zscore", p, metric, $"{p.Name}[{p.Pid}] · {ProcessIndex.MetricLabel(metric)} sapma taraması",
            string.Join(" ", parts), sig,
            new[]
            {
                new Figure("Sapma sayısı", hits.Count.ToString(Tr)),
                new Figure("En büyük |z|", hits.Count > 0 ? N(hits.Max(h => Math.Abs(h.Z)), 1) : "–"),
                new Figure("Pencere", $"{window} örnek"),
                new Figure("Periyot", period is { } pp ? $"{pp.Lag} örnek" : "yok"),
            },
            Chart(metric, s, SeriesMath.Ewma(s, 0.3), hits.Select(h => h.Index).ToArray()), null, $"zscore:{p.Pid}:{metric}");
    }

    // ------------------------------------------------------------------ değişim noktası

    AnalysisResult ChangePoint(string id, ProcessRecord p, string metric)
    {
        var s = _ix.Series(p.Pid, metric);
        var (idx, v) = SeriesMath.Valid(s);
        var title = $"{p.Name}[{p.Pid}] · {ProcessIndex.MetricLabel(metric)} değişim noktası";
        var split = SeriesMath.BestSplit(v, Math.Max(4, v.Length / 10));
        if (split is null)
            return Result(id, "changepoint", p, metric, title, "Süreç bu analiz için çok kısa yaşadı; iki ayrı dönem karşılaştırılamıyor.", false,
                Array.Empty<Figure>(), Chart(metric, s), null, $"changepoint:{p.Pid}:{metric}");

        var at = idx[split.Index];
        var delta = split.MeanAfter - split.MeanBefore;
        bool sig = split.TStat >= 6 && Math.Abs(delta) >= Math.Max(0.3 * Math.Max(Math.Abs(split.MeanBefore), Math.Abs(split.MeanAfter)), MinAbs(metric));
        var unit = ProcessIndex.Unit(metric);
        var finding = sig
            ? $"Davranış {Clock(at)}'de kırılıyor: ortalama {V(split.MeanBefore, unit)} → {V(split.MeanAfter, unit)} (t = {N(Math.Min(split.TStat, 999), 1)}). " +
              "Kırılmadan önceki ve sonraki dönemler istatistiksel olarak farklı iki rejim."
            : $"Seri tek bir rejimde görünüyor. En iyi bölme {Clock(at)}'de olsa da fark zayıf (t = {N(split.TStat, 1)}).";

        var step = new double[s.Length];
        for (int i = 0; i < s.Length; i++)
            step[i] = SeriesMath.Has(s[i]) ? (i < at ? split.MeanBefore : split.MeanAfter) : double.NaN;

        return Result(id, "changepoint", p, metric, title, finding, sig,
            new[]
            {
                new Figure("Kırılma anı", Clock(at)),
                new Figure("Önce", $"{V(split.MeanBefore, unit)}"),
                new Figure("Sonra", $"{V(split.MeanAfter, unit)}"),
                new Figure("t istatistiği", N(Math.Min(split.TStat, 999), 1)),
            },
            Chart(metric, s, step, null, at), null, $"changepoint:{p.Pid}:{metric}");
    }

    // ------------------------------------------------------------------ süreklilik

    AnalysisResult Sustained(string id, ProcessRecord p, string metric)
    {
        var s = _ix.Series(p.Pid, metric);
        var (_, v) = SeriesMath.Valid(s);
        double threshold = metric switch
        {
            "cpu" => 80,
            "rss" => C.MemTotalMb * 0.25,
            _ => SeriesMath.Mean(v) + SeriesMath.Std(v),
        };
        var run = SeriesMath.LongestRun(s, threshold);
        int minRun = C.SampleSeconds >= 60 ? 20 : Math.Max(3, C.Samples / 2);
        bool sig = run.Length >= minRun;
        var unit = ProcessIndex.Unit(metric);
        var lifetime = Math.Max(1, v.Length);

        string finding;
        if (run.Length == 0)
        {
            finding = $"{ProcessIndex.MetricLabel(metric)} hiçbir anda {V(threshold, unit, 0)} eşiğine ulaşmadı.";
        }
        else
        {
            var seg = s.Skip(run.Start).Take(run.Length).ToArray();
            finding = $"{V(threshold, unit, 0)} eşiğinin üstünde en uzun kesintisiz dönem {run.Length} örnek ({Clock(run.Start)}–{Clock(run.Start + run.Length - 1)}), " +
                      $"yaşam süresinin %{N(100.0 * run.Length / lifetime, 0)}'i.";
            if (metric == "cpu")
                finding += $" Bu dönemde ortalama {N(SeriesMath.Mean(seg) / 100, 1)} çekirdek dolu.";
            finding += sig ? " Yük kısa bir patlama değil, süreklidir." : " Yük süreklilik ölçütünü karşılamıyor; kısa süreli bir artış.";
        }

        return Result(id, "sustained", p, metric, $"{p.Name}[{p.Pid}] · {ProcessIndex.MetricLabel(metric)} sürekliliği", finding, sig,
            new[]
            {
                new Figure("Eşik", $"{V(threshold, unit, 0)}"),
                new Figure("En uzun dönem", $"{run.Length} örnek"),
                new Figure("Yaşam oranı", $"%{N(100.0 * run.Length / lifetime, 0)}"),
                new Figure("Ölçüt", $"≥ {minRun} örnek"),
            },
            Chart(metric, s, null, null, null, run.Length > 0 ? new[] { run.Start, run.Start + run.Length - 1 } : null),
            null, $"sustained:{p.Pid}:{metric}");
    }

    // ------------------------------------------------------------------ korelasyon

    AnalysisResult Correlate(string id, ProcessRecord p, string metric, string sys)
    {
        if (!ProcessIndex.SystemMetrics.Contains(sys)) throw new ArgumentException($"Bilinmeyen sistem metriği: {sys}");
        var a = _ix.Series(p.Pid, metric);
        var b = _ix.SystemSeries(sys);

        (double R, int Pairs) At(int lag)
        {
            var xa = new List<double>();
            var xb = new List<double>();
            for (int i = 0; i < a.Length; i++)
            {
                int j = i + lag;
                if (j < 0 || j >= b.Length || !SeriesMath.Has(a[i]) || !SeriesMath.Has(b[j])) continue;
                xa.Add(a[i]);
                xb.Add(b[j]);
            }
            return (xa.Count >= 8 ? SeriesMath.Pearson(xa, xb) : double.NaN, xa.Count);
        }

        var zero = At(0);
        var best = Enumerable.Range(-5, 11).Select(l => (Lag: l, Res: At(l)))
            .Where(x => !double.IsNaN(x.Res.R)).OrderByDescending(x => Math.Abs(x.Res.R)).FirstOrDefault();
        var title = $"{p.Name}[{p.Pid}] {ProcessIndex.MetricLabel(metric)} ~ {ProcessIndex.MetricLabel(sys)}";

        if (double.IsNaN(zero.R))
            return Result(id, "corr", p, metric, title, "Karşılaştırma için yeterli ortak örnek yok (en az 8 gerekir).", false,
                Array.Empty<Figure>(), Chart(metric, a), null, $"corr:{p.Pid}:{metric}:{sys}", sys);

        bool sig = Math.Abs(zero.R) >= 0.8 || Math.Abs(best.Res.R) >= 0.85;
        string strength = Math.Abs(zero.R) switch { >= 0.9 => "çok güçlü", >= 0.8 => "güçlü", >= 0.5 => "orta", _ => "zayıf" };
        var finding = $"Pearson r = {N(zero.R, 3)} ({zero.Pairs} ortak örnek): {strength} {(zero.R < 0 ? "ters" : "doğru")} yönlü ilişki.";
        if (best.Lag != 0 && Math.Abs(best.Res.R) > Math.Abs(zero.R) + 0.02)
            finding += $" En güçlü eşleşme {best.Lag} örnek kaydırmayla, r = {N(best.Res.R, 3)}.";
        if (sig && metric == "rss" && sys == "memfree" && zero.R < 0)
            finding += " Süreç belleği arttıkça sistemin boş belleği aynı ölçüde azalıyor.";
        else if (sig && sys == "proccount" && zero.R > 0)
            finding += " Sistemdeki süreç sayısının değişimi büyük ölçüde bu süreçten kaynaklanıyor.";
        else if (!sig)
            finding += " Bu süreç ile sistem göstergesi arasında açıklayıcı bir bağ yok.";

        var chart = Chart(metric, a) with
        {
            CompareMetric = sys,
            CompareLabel = ProcessIndex.MetricLabel(sys),
            Compare = SeriesMath.ToNullable(b),
        };
        return Result(id, "corr", p, metric, title, finding, sig,
            new[]
            {
                new Figure("r (eşzamanlı)", N(zero.R, 3)),
                new Figure("En iyi gecikme", $"{best.Lag} örnek"),
                new Figure("r (en iyi)", N(best.Res.R, 3)),
                new Figure("Ortak örnek", zero.Pairs.ToString(Tr)),
            },
            chart, null, $"corr:{p.Pid}:{metric}:{sys}", sys);
    }

    // ------------------------------------------------------------------ soy

    AnalysisResult Lineage(string id, ProcessRecord p)
    {
        var path = _ix.Lineage(p.Pid);
        var lines = new List<string> { "Mevcut soy (ebeveyn → çocuk):" };
        lines.AddRange(path.Select((x, i) => $"{new string(' ', i * 2)}{x.Pid} {x.Name} ({x.User})"));
        var high = new List<string>();
        var info = new List<string>();
        var parent = C.Find(p.Ppid);

        if (KernelLike.IsMatch(p.Name) && !p.KernelThread)
            high.Add($"'{p.Name}' bir çekirdek iş parçacığı adı taşıyor, ama ebeveyni {(parent is null ? "?" : $"{parent.Name}[{parent.Pid}]")}; " +
                     $"gerçek çekirdek iş parçacıklarının ebeveyni kthreadd[2]'dir. Diskteki programı: {p.Exe}.");

        List<ProcessRecord>? original = null;
        if (p.OriginalPpid is { } op)
        {
            var orig = C.Find(op);
            info.Add($"Yetim süreç: asıl ebeveyni {orig?.Name ?? "?"}[{op}] {(p.ReparentedAt is { } ra ? Clock(ra) : "?")}'de sonlandı ve süreç init'e devredildi.");
            original = orig is null ? null : _ix.Lineage(orig.Pid).Append(p).ToList();
            if (original is not null)
            {
                lines.Add("Denetim kaydına göre asıl soy:");
                lines.AddRange(original.Select((x, i) => $"{new string(' ', i * 2)}{x.Pid} {x.Name} ({x.User})"));
            }
        }

        foreach (var chain in new[] { path, original })
        {
            if (chain is null) continue;
            var webIdx = chain.FindIndex(x => WebServers.Contains(x.Name));
            if (webIdx >= 0 && chain.Skip(webIdx + 1).Any(x => Shells.Contains(x.Name)))
            {
                high.Add($"Web sunucusu işçisinin ({chain[webIdx].Name}[{chain[webIdx].Pid}]) altından kabuk/indirici başlatılmış. Bu, uzaktan kod çalıştırmanın tipik izidir.");
                break;
            }
        }

        if (parent is not null && parent.Uid != p.Uid && parent.Uid != 0)
            info.Add($"Ebeveynden farklı kullanıcıyla çalışıyor ({parent.User} → {p.User}).");

        bool sig = high.Count > 0;
        string finding = sig
            ? string.Join(" ", high)
            : info.Count > 0 ? string.Join(" ", info) + " Bunun dışında soy olağan."
            : $"Soy olağan: {string.Join(" → ", path.Select(x => x.Name))}.";
        if (sig && info.Count > 0) finding += " " + string.Join(" ", info);

        return Result(id, "lineage", p, null, $"{p.Name}[{p.Pid}] · soy incelemesi", finding, sig,
            new[]
            {
                new Figure("Derinlik", (path.Count - 1).ToString(Tr)),
                new Figure("Ebeveyn", parent is null ? "–" : $"{parent.Name}[{parent.Pid}]"),
                new Figure("Yüksek riskli bulgu", high.Count.ToString(Tr)),
                new Figure("Bilgi notu", info.Count.ToString(Tr)),
            }, null, lines.ToArray(), $"lineage:{p.Pid}");
    }

    // ------------------------------------------------------------------ çoğalma

    AnalysisResult Fanout(string id, ProcessRecord p)
    {
        var desc = _ix.Descendants(p.Pid);
        var series = _ix.Series(p.Pid, "descendants");
        var (idx, v) = SeriesMath.Valid(series);
        double max = v.Length > 0 ? v.Max() : 0;
        int baseDepth = _ix.DepthOf(p.Pid);
        var gens = desc.GroupBy(d => _ix.DepthOf(d.Pid) - baseDepth).OrderBy(g => g.Key).ToList();
        int sameName = desc.Count(d => d.Name == p.Name);

        // Büyüme penceresinde log2(soy) ~ zaman doğrusu: eğimin tersi ikiye katlanma süresidir.
        double? doubling = null;
        int firstGrow = Array.FindIndex(series, x => SeriesMath.Has(x) && x > 0);
        int peak = Array.IndexOf(series, max);
        if (firstGrow >= 0 && peak - firstGrow >= 3)
        {
            var xs = new List<double>();
            var ys = new List<double>();
            for (int t = firstGrow; t <= peak; t++)
            {
                if (!SeriesMath.Has(series[t])) continue;
                xs.Add(t);
                ys.Add(Math.Log2(series[t] + 1));
            }
            var fit = SeriesMath.Regress(xs, ys);
            if (fit.Slope > 0 && fit.R2 > 0.8) doubling = 1 / fit.Slope;
        }

        bool selfReplicating = desc.Count > 0 && sameName >= 0.8 * desc.Count;
        bool sig = max >= 50 && doubling is <= 3 && selfReplicating;
        string finding;
        if (sig)
            finding = $"Soy {N(max, 0)} canlı sürece ulaştı ve yaklaşık her {N(doubling!.Value, 1)} {(C.SampleSeconds >= 60 ? "dakikada" : "örnekte")} ikiye katlandı. " +
                      $"Torunların %{N(100.0 * sameName / desc.Count, 0)}'i '{p.Name}' programının kopyası. Kendini çoğaltan süreç: üstel büyüme süreç tablosunu tüketir.";
        else if (desc.Count == 0)
            finding = "Bu sürecin hiç alt süreci yok.";
        else
            finding = $"Alt süreç sayısı sınırlı (en fazla {N(max, 0)} canlı, toplam {desc.Count}). " +
                      (doubling is null ? "Üstel bir büyüme görülmüyor." : $"Büyüme var ama kontrollü ({gens.Count} kuşak).") +
                      (selfReplicating ? "" : " Çocuklar farklı programlar; meşru bir iş dağıtımı gibi.");

        var lines = gens.Select(g => $"Kuşak {g.Key}: {g.Count()} süreç ({string.Join(", ", g.GroupBy(x => x.Name).Select(n => $"{n.Key} ×{n.Count()}"))})").ToList();

        return Result(id, "fanout", p, "descendants", $"{p.Name}[{p.Pid}] · çoğalma analizi", finding, sig,
            new[]
            {
                new Figure("Toplam alt süreç", desc.Count.ToString(Tr)),
                new Figure("En çok canlı", N(max, 0)),
                new Figure("Kuşak", gens.Count.ToString(Tr)),
                new Figure("İkiye katlanma", doubling is null ? "–" : $"{N(doubling.Value, 1)} örnek"),
            },
            Chart("descendants", series), lines.Take(14).ToArray(), $"fanout:{p.Pid}");
    }

    // ------------------------------------------------------------------ çocuk durumu

    AnalysisResult ChildState(string id, ProcessRecord p)
    {
        var kids = _ix.Children(p.Pid);
        var zombies = _ix.Series(p.Pid, "zombies");
        int last = Array.FindLastIndex(zombies, SeriesMath.Has);
        int zNow = last >= 0 ? (int)zombies[last] : 0;
        int exited = kids.Count(k => k.ExitAt is not null && (last < 0 || k.ExitAt <= last));
        int reaped = kids.Count(k => k.ReapedAt is not null && (last < 0 || k.ReapedAt <= last));
        int alive = kids.Count(k => last >= 0 && k.StateAt(last) == ProcState.Alive);

        // Toplama oranının kırıldığı an: ilk kalıcı zombinin göründüğü örnek.
        int firstZombie = Array.FindIndex(zombies, z => SeriesMath.Has(z) && z > 0);
        string ratio = "";
        if (firstZombie > 0)
        {
            var before = kids.Where(k => k.ExitAt is { } e && e < firstZombie).ToList();
            var after = kids.Where(k => k.ExitAt is { } e && e >= firstZombie && e <= last).ToList();
            double rb = before.Count == 0 ? 100 : 100.0 * before.Count(k => k.ReapedAt is not null) / before.Count;
            double ra = after.Count == 0 ? 100 : 100.0 * after.Count(k => k.ReapedAt is not null && k.ReapedAt <= last) / after.Count;
            ratio = $" Toplama oranı {Clock(firstZombie)} öncesi %{N(rb, 0)}, sonrası %{N(ra, 0)}.";
        }

        var (zi, zv) = SeriesMath.Valid(zombies);
        var growth = zv.Length >= 5 ? SeriesMath.Regress(zi.Select(i => (double)i).ToArray(), zv).Slope : 0;
        bool sig = zNow >= 20 && growth > 0;
        string finding = sig
            ? $"{kids.Count} çocuktan {zNow} tanesi zombi: çalışmasını bitirmiş, ama ebeveyn çıkış durumunu wait() ile almadığı için süreç tablosunda duruyor. " +
              $"Zombi sayısı her {(C.SampleSeconds >= 60 ? "dakika" : "örnek")} ~{N(growth, 1)} artıyor.{ratio} Zombiye sinyal gönderilemez; sorumlu ebeveyndir."
            : kids.Count == 0
                ? "Bu sürecin çocuğu yok."
                : $"Çocuklar düzgün toplanıyor: {exited} çocuk çıktı, {reaped} tanesi toplandı. Birikmiş zombi yok ({zNow}).";

        return Result(id, "children", p, "zombies", $"{p.Name}[{p.Pid}] · çocuk süreç durumu", finding, sig,
            new[]
            {
                new Figure("Toplam çocuk", kids.Count.ToString(Tr)),
                new Figure("Şu an çalışan", alive.ToString(Tr)),
                new Figure("Zombi", zNow.ToString(Tr)),
                new Figure("Toplanan", reaped.ToString(Tr)),
            },
            Chart("zombies", zombies), null, $"children:{p.Pid}");
    }

    // ------------------------------------------------------------------ öznitelikler

    AnalysisResult Attributes(string id, ProcessRecord p)
    {
        var flags = new List<string>();
        if (p.Exe.StartsWith("/tmp") || p.Exe.StartsWith("/dev/shm") || p.Exe.StartsWith("/var/tmp") || p.Cwd.StartsWith("/tmp"))
            flags.Add("Geçici dizinden çalışıyor (/tmp ya da benzeri). Kurulu yazılımlar buradan çalışmaz.");
        if (p.Exe.Contains("(deleted)"))
            flags.Add("Çalıştırılabilir dosya başlatıldıktan sonra diskten silinmiş. İz gizleme davranışı.");
        if (KernelLike.IsMatch(p.Name) && !p.KernelThread && !string.IsNullOrEmpty(p.Exe))
            flags.Add("Çekirdek iş parçacığı adı taşıyor ama diskteki bir programdan çalışıyor.");
        foreach (var conn in p.Net)
            foreach (var port in SuspiciousPorts)
                if (conn.Contains($":{port} ")) flags.Add($"{port} numaralı porta bağlantı: madencilik havuzu ya da arka kapılarda yaygın bir port.");
        if (p.OomScoreAdj < 0)
            flags.Add($"oom_score_adj = {p.OomScoreAdj}: OOM öldürücüsünden korunuyor. Bellek tükenirse bunun yerine başka bir süreç öldürülür.");
        if (p.User == "www-data" && !WebServers.Contains(p.Name) && !p.Exe.StartsWith("/usr/") && !p.Exe.StartsWith("/bin/") && p.Exe.Length > 0)
            flags.Add("Web sunucusu kullanıcısı (www-data) sistem dışı bir programı çalıştırıyor.");

        var lines = new List<string>
        {
            $"Kullanıcı: {p.User} (uid {p.Uid})",
            $"Komut satırı: {p.Cmdline}",
            $"Çalıştırılabilir: {(p.KernelThread ? "(çekirdek iş parçacığı, dosya yok)" : p.Exe)}",
            $"Çalışma dizini: {p.Cwd}",
            $"İş parçacığı: {p.Threads}",
            $"oom_score_adj: {p.OomScoreAdj}",
            $"Başlangıç: {Clock(p.Start)}" + (p.ExitAt is { } e ? $" · çıkış: {Clock(e)}" + (p.ExitSignal is { } sigName ? $" ({sigName}, kod {p.ExitCode})" : "") : ""),
        };
        if (p.ExitAt is not null && p.ReapedAt is null) lines.Add("Durum: zombi (toplanmadı)");
        if (p.OpenFiles.Length > 0) lines.Add($"Açık dosyalar: {string.Join(" · ", p.OpenFiles)}");
        if (p.Net.Length > 0) lines.Add($"Ağ: {string.Join(" · ", p.Net)}");

        bool sig = flags.Count > 0;
        var finding = sig ? string.Join(" ", flags) : "Öznitelikler olağan: bilinen bir yoldan, beklenen kullanıcıyla ve olağan bağlantılarla çalışıyor.";
        return Result(id, "attrs", p, null, $"{p.Name}[{p.Pid}] · öznitelik incelemesi", finding, sig,
            new[]
            {
                new Figure("Kullanıcı", p.User),
                new Figure("İş parçacığı", p.Threads.ToString(Tr)),
                new Figure("Ağ bağlantısı", p.Net.Length.ToString(Tr)),
                new Figure("İşaret", flags.Count.ToString(Tr)),
            }, null, lines.ToArray(), $"attrs:{p.Pid}");
    }
}
