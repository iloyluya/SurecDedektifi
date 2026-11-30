using SurecDedektifi.Domain;

namespace SurecDedektifi.Investigations;

public sealed record VerdictRequest(int SuspectPid, Mechanism Mechanism, string[] EvidenceIds, string Conclusion);

public sealed record EvidenceReview(string Key, string Title, bool Collected, double Weight, string Explanation);

public sealed record MisleadReview(string EvidenceId, string Title, string Explanation);

public sealed record VerdictReport(
    int Score, string Grade, string GradeText,
    int SuspectScore, string SuspectNote, int MechanismScore, string MechanismNote, int EvidenceScore, string EvidenceNote,
    int SuspectPid, string SuspectName, int TruePid, string TrueName,
    string ChosenMechanism, string TrueMechanism,
    EvidenceReview[] KeyEvidence, MisleadReview[] Misleading, string[] Irrelevant,
    string Narrative, string Conclusion, int AnalysesRun, int EvidenceSubmitted, DateTime At);

/// <summary>
/// Hükmü puanlar: şüpheli (40), mekanizma (25), delil kalitesi (35).
/// Delil puanı vakanın kilit delillerinin ağırlıklarından gelir; yanıltıcı izleri delil olarak
/// sunmak puan düşürür. Şüphelinin ebeveyni ya da soyundan biri "yakın ama yanlış" sayılır.
/// </summary>
public static class VerdictEvaluator
{
    const int SuspectMax = 40, SuspectPartial = 15, MechanismMax = 25, EvidenceMax = 35, MisleadPenalty = 7;

    public static VerdictReport Evaluate(Investigation inv, VerdictRequest req)
    {
        var c = inv.Case;
        var sol = c.Solution ?? throw new InvalidOperationException("Bu kayıt için çözüm anahtarı yok; canlı kayıtta hüküm puanlanmaz.");
        var chosen = inv.Index.Get(req.SuspectPid);
        var truth = inv.Index.Get(sol.SuspectPid);
        var submitted = inv.Evidence.Where(e => req.EvidenceIds.Contains(e.Id)).ToList();
        if (submitted.Count < 2) throw new ArgumentException("Hükmü desteklemek için en az iki delil seçin.");

        // Şüpheli
        int suspectScore;
        string suspectNote;
        bool isParent = truth.Ppid == chosen.Pid && chosen.Pid > 2;
        bool isDescendant = inv.Index.IsDescendant(chosen.Pid, truth.Pid);
        if (chosen.Pid == truth.Pid)
        {
            suspectScore = SuspectMax;
            suspectNote = "Sorumlu süreç doğru belirlendi.";
        }
        else if (sol.PartialPids.Contains(chosen.Pid) || isParent || isDescendant)
        {
            suspectScore = SuspectPartial;
            suspectNote = isDescendant
                ? $"Yakın ama değil: {chosen.Name}[{chosen.Pid}], asıl sorumlunun ({truth.Name}[{truth.Pid}]) ürettiği süreçlerden biri. Belirti, kaynak değil."
                : $"Yakın ama değil: {chosen.Name}[{chosen.Pid}] olay zincirinde yer alıyor, ancak kaynağı tüketen süreç {truth.Name}[{truth.Pid}].";
        }
        else
        {
            suspectScore = 0;
            suspectNote = $"Yanlış süreç. {chosen.Name}[{chosen.Pid}] olayı açıklamıyor; sorumlu {truth.Name}[{truth.Pid}].";
        }

        // Mekanizma
        bool mechOk = req.Mechanism == sol.Mechanism;
        int mechScore = mechOk ? MechanismMax : 0;
        var mechNote = mechOk ? "Kök neden mekanizması doğru." : $"Mekanizma yanlış: doğru yanıt '{MechanismText.Label(sol.Mechanism)}'.";

        // Deliller
        var keys = submitted.Select(e => e.Key).ToHashSet();
        double covered = sol.KeyEvidence.Where(k => keys.Contains(k.Key)).Sum(k => k.Value);
        var misleading = submitted.Where(e => sol.Misleading.ContainsKey(e.Key)).ToList();
        int evidenceScore = Math.Max(0, (int)Math.Round(covered * EvidenceMax) - misleading.Count * MisleadPenalty);
        var evidenceNote = $"Kilit delillerin %{Math.Round(covered * 100)}'i sunuldu" +
                           (misleading.Count > 0 ? $"; {misleading.Count} yanıltıcı iz delil olarak kullanıldı (−{misleading.Count * MisleadPenalty})." : ".");

        var keyReview = sol.KeyEvidence.Select(k => new EvidenceReview(
            k.Key, KeyTitle(inv, k.Key), keys.Contains(k.Key), k.Value,
            sol.KeyExplanations.GetValueOrDefault(k.Key, ""))).ToArray();
        var misleadReview = misleading.Select(m => new MisleadReview(m.Id, m.Title, sol.Misleading[m.Key])).ToArray();
        var irrelevant = submitted.Where(e => !sol.KeyEvidence.ContainsKey(e.Key) && !sol.Misleading.ContainsKey(e.Key))
                                  .Select(e => $"{e.Id} · {e.Title}").ToArray();

        int score = suspectScore + mechScore + evidenceScore;
        var (grade, gradeText) = score switch
        {
            >= 85 => ("DAVA ÇÖZÜLDÜ", "Sorumlu, mekanizma ve kanıt zinciri tutarlı. Rapor teknik incelemeye hazır."),
            >= 60 => ("KISMEN KANITLANDI", "Doğru yöndesiniz, ancak hüküm ya da kanıt zinciri eksik. Raporu gözden kaçanlarla tamamlayın."),
            _ => ("YETERSİZ", "Hüküm verilerle desteklenmiyor. Yanıltıcı izleri ve kilit delilleri inceleyin."),
        };

        return new VerdictReport(
            score, grade, gradeText,
            suspectScore, suspectNote, mechScore, mechNote, evidenceScore, evidenceNote,
            chosen.Pid, chosen.Name, truth.Pid, truth.Name,
            MechanismText.Label(req.Mechanism), MechanismText.Label(sol.Mechanism),
            keyReview, misleadReview, irrelevant, sol.Narrative, req.Conclusion.Trim(),
            inv.Analyses.Count, submitted.Count, DateTime.UtcNow);
    }

    static string KeyTitle(Investigation inv, string key)
    {
        var parts = key.Split(':');
        if (parts[0] == "event")
        {
            var e = inv.Case.Events.FirstOrDefault(x => x.Tag == parts[1]);
            return e is null ? key : $"Kayıt {inv.Case.ClockAt(e.Minute)} · {e.Source}";
        }
        var tool = Forensics.AnalysisEngine.ToolNames.GetValueOrDefault(parts[0], parts[0]);
        var pid = int.TryParse(parts.ElementAtOrDefault(1), out var p) ? p : 0;
        var name = inv.Case.Find(pid)?.Name ?? "?";
        var metric = parts.Length > 2 ? $" · {Forensics.ProcessIndex.MetricLabel(parts[2])}" : "";
        var sys = parts.Length > 3 ? $" ~ {Forensics.ProcessIndex.MetricLabel(parts[3])}" : "";
        return $"{tool}: {name}[{pid}]{metric}{sys}";
    }
}
