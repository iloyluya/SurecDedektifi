namespace SurecDedektifi.Forensics;

public sealed record LinearFit(double Slope, double Intercept, double R2, int N);

public sealed record SplitPoint(int Index, double MeanBefore, double MeanAfter, double TStat);

public sealed record Run(int Start, int Length);

/// <summary>
/// Zaman serisi analizinin saf matematiği. Hiçbiri vakaya özgü değildir; aynı fonksiyonlar
/// canlı sistem kaydına da uygulanır. Eksik örnekler NaN ile gösterilir.
/// </summary>
public static class SeriesMath
{
    public static bool Has(double v) => !double.IsNaN(v);

    public static (int[] Index, double[] Values) Valid(double[] s)
    {
        var idx = new List<int>();
        var val = new List<double>();
        for (int i = 0; i < s.Length; i++)
            if (Has(s[i])) { idx.Add(i); val.Add(s[i]); }
        return (idx.ToArray(), val.ToArray());
    }

    public static double Mean(IReadOnlyList<double> xs) => xs.Count == 0 ? 0 : xs.Average();

    public static double Std(IReadOnlyList<double> xs)
    {
        if (xs.Count < 2) return 0;
        var m = Mean(xs);
        return Math.Sqrt(xs.Sum(x => (x - m) * (x - m)) / (xs.Count - 1));
    }

    /// <summary>En küçük kareler doğrusu ve belirlilik katsayısı (R²).</summary>
    public static LinearFit Regress(IReadOnlyList<double> x, IReadOnlyList<double> y)
    {
        int n = x.Count;
        if (n < 3) return new LinearFit(0, n > 0 ? y[0] : 0, 0, n);
        double mx = Mean(x), my = Mean(y), sxy = 0, sxx = 0, syy = 0;
        for (int i = 0; i < n; i++)
        {
            sxy += (x[i] - mx) * (y[i] - my);
            sxx += (x[i] - mx) * (x[i] - mx);
            syy += (y[i] - my) * (y[i] - my);
        }
        if (sxx == 0) return new LinearFit(0, my, 0, n);
        var slope = sxy / sxx;
        var r2 = syy == 0 ? 0 : (sxy * sxy) / (sxx * syy);
        return new LinearFit(slope, my - slope * mx, r2, n);
    }

    public static double Pearson(IReadOnlyList<double> a, IReadOnlyList<double> b)
    {
        int n = Math.Min(a.Count, b.Count);
        if (n < 3) return 0;
        double ma = 0, mb = 0;
        for (int i = 0; i < n; i++) { ma += a[i]; mb += b[i]; }
        ma /= n; mb /= n;
        double sab = 0, saa = 0, sbb = 0;
        for (int i = 0; i < n; i++)
        {
            sab += (a[i] - ma) * (b[i] - mb);
            saa += (a[i] - ma) * (a[i] - ma);
            sbb += (b[i] - mb) * (b[i] - mb);
        }
        return saa == 0 || sbb == 0 ? 0 : sab / Math.Sqrt(saa * sbb);
    }

    /// <summary>Üstel ağırlıklı hareketli ortalama: gürültüyü bastırıp eğilimi gösterir.</summary>
    public static double[] Ewma(double[] s, double alpha)
    {
        var r = new double[s.Length];
        double? prev = null;
        for (int i = 0; i < s.Length; i++)
        {
            if (!Has(s[i])) { r[i] = double.NaN; continue; }
            prev = prev is null ? s[i] : alpha * s[i] + (1 - alpha) * prev.Value;
            r[i] = prev.Value;
        }
        return r;
    }

    /// <summary>
    /// Kayan pencere z-skoru: her örnek, kendinden önceki pencerenin ortalama ve sapmasıyla karşılaştırılır.
    /// Sapma için taban değer kullanılır; düz bir serideki küçük oynamalar anomali sayılmaz.
    /// </summary>
    public static List<(int Index, double Z)> RollingZ(double[] s, int window, double threshold, double stdFloor)
    {
        var hits = new List<(int, double)>();
        for (int i = window; i < s.Length; i++)
        {
            if (!Has(s[i])) continue;
            var past = new List<double>();
            for (int j = i - window; j < i; j++) if (Has(s[j])) past.Add(s[j]);
            if (past.Count < window / 2) continue;
            var sd = Math.Max(Std(past), stdFloor);
            var z = (s[i] - Mean(past)) / sd;
            if (Math.Abs(z) >= threshold) hits.Add((i, z));
        }
        return hits;
    }

    /// <summary>Otokorelasyon ile baskın periyot. Zamanlanmış (cron) işler belirgin bir periyot verir.</summary>
    public static (int Lag, double Acf)? Periodicity(double[] s, int minLag, int maxLag, double minAcf = 0.45)
    {
        var (_, v) = Valid(s);
        if (v.Length < maxLag * 2) return null;
        var m = Mean(v);
        double denom = v.Sum(x => (x - m) * (x - m));
        if (denom == 0) return null;
        (int, double)? best = null;
        for (int lag = minLag; lag <= maxLag; lag++)
        {
            double num = 0;
            for (int i = 0; i + lag < v.Length; i++) num += (v[i] - m) * (v[i + lag] - m);
            var acf = num / denom;
            if (acf >= minAcf && (best is null || acf > best.Value.Item2)) best = (lag, acf);
        }
        return best;
    }

    /// <summary>
    /// Tek değişim noktası: seriyi iki parçaya bölen ve toplam kare hatayı en aza indiren nokta
    /// (ikili bölütleme). Anlamlılık, iki ortalama arasındaki Welch t-istatistiğiyle ölçülür.
    /// </summary>
    public static SplitPoint? BestSplit(IReadOnlyList<double> v, int minSegment)
    {
        int n = v.Count;
        if (n < minSegment * 2) return null;
        var prefix = new double[n + 1];
        var prefixSq = new double[n + 1];
        for (int i = 0; i < n; i++)
        {
            prefix[i + 1] = prefix[i] + v[i];
            prefixSq[i + 1] = prefixSq[i] + v[i] * v[i];
        }
        double Sse(int a, int b)
        {
            int len = b - a;
            var sum = prefix[b] - prefix[a];
            return (prefixSq[b] - prefixSq[a]) - sum * sum / len;
        }

        int bestK = -1;
        double bestCost = double.MaxValue;
        for (int k = minSegment; k <= n - minSegment; k++)
        {
            var cost = Sse(0, k) + Sse(k, n);
            if (cost < bestCost) { bestCost = cost; bestK = k; }
        }
        if (bestK < 0) return null;

        var before = v.Take(bestK).ToList();
        var after = v.Skip(bestK).ToList();
        double m1 = Mean(before), m2 = Mean(after);
        double v1 = Math.Pow(Std(before), 2), v2 = Math.Pow(Std(after), 2);
        var se = Math.Sqrt(v1 / before.Count + v2 / after.Count);
        var t = se == 0 ? (m1 == m2 ? 0 : 999) : Math.Abs(m2 - m1) / se;
        return new SplitPoint(bestK, m1, m2, t);
    }

    /// <summary>Eşiğin üstünde kalan en uzun kesintisiz dizi.</summary>
    public static Run LongestRun(double[] s, double threshold)
    {
        int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (Has(s[i]) && s[i] >= threshold)
            {
                if (curLen == 0) curStart = i;
                curLen++;
                if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
            }
            else curLen = 0;
        }
        return new Run(bestStart, bestLen);
    }

    public static double?[] ToNullable(double[] s) => s.Select(x => Has(x) ? Math.Round(x, 2) : (double?)null).ToArray();
}
