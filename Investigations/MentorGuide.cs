namespace SurecDedektifi.Investigations;

public sealed record GuideStep(string Id, string Title, string Note, bool Done);

public sealed record GuideView(int Current, GuideStep[] Steps);

/// <summary>
/// Eğitim dosyasındaki kıdemli müfettiş notları. Adımların tamamlanıp tamamlanmadığı,
/// soruşturmanın kayıtlı durumuna (incelenen süreçler, analizler, deliller) bakılarak belirlenir.
/// </summary>
public static class MentorGuide
{
    sealed record Rule(string Id, string Title, string Note, Func<Investigation, bool> Done);

    static readonly Rule[] Rules =
    {
        new("brifing", "Olay bildirimini oku",
            "Her soruşturma belirtiden başlar, sonuçtan değil. Bildirimi okuyun: ne zaman başladı, kim ne gözlemledi, hangi varsayım şimdiden dosyaya yazılmış?",
            i => i.Signals.Contains("brief-read")),
        new("pano", "Şüpheli süreci panoda incele",
            "Soruşturma panosunda reportd[1300]'ü bulun ve kartına tıklayarak inceleme masasını açın. Zaman kaydırıcısını 01:40 civarına getirip süreçlerin o anki durumuna bakın.",
            i => i.Inspected.Contains(1300)),
        new("degisim", "Değişim noktasını bul",
            "İnceleme masasında metrik olarak CPU'yu seçip 'Değişim noktası' aracını çalıştırın. Araç, seriyi iki rejime ayıran anı ve iki ortalamanın farkını t istatistiğiyle verir.",
            i => i.Analyses.Any(a => a.Tool == "changepoint" && a.Pid == 1300 && a.Metric == "cpu")),
        new("delil", "Bulguyu delil defterine kaydet",
            "Anlamlı bulunan sonucu 'Delil olarak kaydet' ile deftere geçirin. Her delil bir bütünlük özetiyle mühürlenir; hükümde yalnızca defterdeki deliller kullanılabilir.",
            i => i.Evidence.Any(e => e.Key == "changepoint:1300:cpu")),
        new("olay", "Zaman çizelgesindeki tetikleyiciyi etiketle",
            "Alttaki zaman çizelgesinde değişim anına denk gelen reportd kaydını (SIGHUP, yeniden yükleme) bulun ve delil olarak etiketleyin. Veri ile günlük aynı anı gösteriyorsa nedensellik güçlenir.",
            i => i.Evidence.Any(e => e.Key == "event:reload")),
        new("yanilti", "Rakip hipotezi sına",
            "Nöbetçi mühendis logrotate'ten şüpheleniyor. logrotate[3100] üzerinde bir analiz çalıştırın (ör. z-skor ya da süreklilik). Sonuç, logrotate'in olayın süresini açıklayıp açıklamadığını gösterecek.",
            i => i.Analyses.Any(a => a.Pid == 3100)),
        new("sureklilik", "Sürekliliği kanıtla",
            "reportd'nin CPU kullanımının kısa bir sıçrama değil, kesintisiz olduğunu 'Süreklilik' aracıyla gösterin ve delil olarak kaydedin.",
            i => i.Evidence.Any(e => e.Key == "sustained:1300:cpu")),
        new("hukum", "Hükmü ver",
            "Hüküm tutanağını açın: sorumlu süreci, mekanizmayı ve destekleyen delilleri seçin. Yanıltıcı izleri delil olarak sunmak puan düşürür.",
            i => i.Verdict is not null),
    };

    public static GuideView? View(Investigation inv)
    {
        if (!inv.Case.IsTraining) return null;
        var steps = Rules.Select(r => new GuideStep(r.Id, r.Title, r.Note, r.Done(inv))).ToArray();
        var current = Array.FindIndex(steps, s => !s.Done);
        return new GuideView(current < 0 ? steps.Length : current, steps);
    }
}
