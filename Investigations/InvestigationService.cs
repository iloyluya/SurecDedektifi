using SurecDedektifi.Cases;
using SurecDedektifi.Domain;
using SurecDedektifi.Forensics;
using SurecDedektifi.Live;

namespace SurecDedektifi.Investigations;

public sealed record CaseSummary(string Id, string Code, string Title, string Host, string Difficulty, bool IsTraining, string Brief, string ReportedBy, string Window);

public sealed record CaseHeader(
    string Id, string Code, string Title, string Host, string Os, string Brief, string ReportedBy, string[] Symptoms,
    string Difficulty, bool IsTraining, bool IsLive, double SampleSeconds, int Samples, int IncidentAt,
    double MemTotalMb, int Cores, string[] Clocks, int ProcessTotal);

public sealed record SystemView(double?[] MemFree, double?[] Load, double?[] ProcCount);

public sealed record EventView(int Id, int Minute, string Clock, string Source, string Message, int? Pid, string Key);

public sealed record MechanismOption(Mechanism Value, string Label);

public sealed record InvestigationView(
    string Id, CaseHeader Case, SystemView System, EventView[] Events, List<TreeNode> Tree,
    AnalysisResult[] Analyses, EvidenceItem[] Evidence, JournalEntry[] Journal,
    int[] Inspected, Dictionary<int, string> Marks, List<Indicator>? Scan,
    GuideView? Guide, VerdictReport? Verdict, MechanismOption[] Mechanisms);

public sealed record LineageItem(int Pid, string Name);

public sealed record Dossier(
    int Pid, int Ppid, string Name, string User, int Uid, string Cmdline, string Exe, string Cwd, int Threads, int OomScoreAdj,
    string[] OpenFiles, string[] Net, bool Kernel, int Start, int? ExitAt, int? ReapedAt, string? ExitSignal,
    int? OriginalPpid, int? ReparentedAt, LineageItem[] Lineage, int ChildCount, int DescendantCount,
    Dictionary<string, double?[]> Series, int[] Events, string[] AnalysisIds);

public sealed record EvidenceRequest(string? AnalysisId, int? EventId, string? Note);

public sealed record MarkRequest(int Pid, string? Mark);

public sealed record SignalRequest(string Key);

/// <summary>Soruşturma işlemleri. Her işlem soruşturma günlüğüne düşülür.</summary>
public sealed class InvestigationService
{
    readonly InvestigationStore _store;
    readonly Dictionary<string, CaseFile> _cases = new();
    readonly object _caseGate = new();

    public InvestigationService(InvestigationStore store) => _store = store;

    CaseFile LoadCase(string id)
    {
        lock (_caseGate)
        {
            if (!_cases.TryGetValue(id, out var c)) _cases[id] = c = CaseLibrary.Load(id);
            return c;
        }
    }

    public IEnumerable<CaseSummary> Cases() => CaseLibrary.Ids.Select(LoadCase).Select(c => new CaseSummary(
        c.Id, c.Code, c.Title, c.Host, c.Difficulty, c.IsTraining, c.Brief, c.ReportedBy,
        $"{c.ClockAt(0)}–{c.ClockAt(c.Samples - 1)}"));

    public InvestigationView Open(string caseId) => View(_store.Open(LoadCase(caseId)));

    public async Task<InvestigationView> OpenLive(CancellationToken ct)
    {
        var c = await LiveCapture.CaptureAsync(ct);
        var inv = _store.Open(c);
        inv.Log("kayıt", $"Canlı kayıt alındı: {c.Processes.Count} süreç, {c.Samples} örnek.");
        return View(inv);
    }

    public InvestigationView Get(string id) => View(_store.Get(id));

    public InvestigationView View(Investigation inv)
    {
        lock (inv.Sync)
        {
            var c = inv.Case;
            inv.Tree ??= new ProcessTreeBuilder(inv.Index).Build();
            return new InvestigationView(
                inv.Id,
                new CaseHeader(c.Id, c.Code, c.Title, c.Host, c.Os, c.Brief, c.ReportedBy, c.Symptoms, c.Difficulty, c.IsTraining, c.IsLive,
                    c.SampleSeconds, c.Samples, c.IncidentAt, c.MemTotalMb, c.Cores,
                    Enumerable.Range(0, c.Samples).Select(c.ClockAt).ToArray(), c.Processes.Count),
                new SystemView(SeriesMath.ToNullable(c.MemFree), SeriesMath.ToNullable(c.Load), SeriesMath.ToNullable(c.ProcCount)),
                c.Events.Select(e => new EventView(e.Id, e.Minute, c.ClockAt(e.Minute), e.Source, e.Message, e.Pid, $"event:{e.Tag}")).ToArray(),
                inv.Tree,
                inv.Analyses.ToArray(),
                inv.Evidence.ToArray(),
                inv.Journal.ToArray(),
                inv.Inspected.ToArray(),
                new Dictionary<int, string>(inv.Marks),
                inv.ScanResult,
                MentorGuide.View(inv),
                inv.Verdict,
                Enum.GetValues<Mechanism>().Select(m => new MechanismOption(m, MechanismText.Label(m))).ToArray());
        }
    }

    public Dossier Inspect(string id, int pid)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            var p = inv.Index.Get(pid);
            if (inv.Inspected.Add(pid)) inv.Log("inceleme", $"{p.Name}[{pid}] inceleme masasına alındı.");
            var series = ProcessIndex.ProcessMetrics.ToDictionary(m => m, m => SeriesMath.ToNullable(inv.Index.Series(pid, m)));
            return new Dossier(
                p.Pid, p.Ppid, p.Name, p.User, p.Uid, p.Cmdline, p.Exe, p.Cwd, p.Threads, p.OomScoreAdj,
                p.OpenFiles, p.Net, p.KernelThread, p.Start, p.ExitAt, p.ReapedAt, p.ExitSignal,
                p.OriginalPpid, p.ReparentedAt,
                inv.Index.Lineage(pid).Select(x => new LineageItem(x.Pid, x.Name)).ToArray(),
                inv.Index.Children(pid).Count, inv.Index.Descendants(pid).Count,
                series,
                inv.Case.Events.Where(e => e.Pid == pid).Select(e => e.Id).ToArray(),
                inv.Analyses.Where(a => a.Pid == pid).Select(a => a.Id).ToArray());
        }
    }

    public AnalysisResult Analyze(string id, AnalysisRequest req)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            var result = inv.Engine.Run(inv.NextAnalysisId(), req);
            inv.Analyses.Add(result);
            inv.Log("analiz", $"{result.Id} · {result.ToolName} · {result.ProcessName}[{result.Pid}]" +
                              (result.Metric is null ? "" : $" · {ProcessIndex.MetricLabel(result.Metric)}") +
                              $" → {(result.Significant ? "anlamlı bulgu" : "anlamlı değil")}");
            return result;
        }
    }

    public List<Indicator> Scan(string id)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            inv.ScanResult = new AnomalyScanner(inv.Index).Scan();
            inv.Log("tarama", $"Sistem geneli ön tarama: {inv.ScanResult.Count} ipucu listelendi.");
            return inv.ScanResult;
        }
    }

    public EvidenceItem AddEvidence(string id, EvidenceRequest req)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            if (inv.Verdict is not null) throw new InvalidOperationException("Hüküm verildi; dosya kapandı.");
            var c = inv.Case;
            string key, kind, title, summary;
            bool sig;
            int? pid, minute;
            if (req.AnalysisId is { } aid)
            {
                var a = inv.Analyses.FirstOrDefault(x => x.Id == aid) ?? throw new KeyNotFoundException($"Analiz {aid} bulunamadı.");
                (key, kind, title, summary, sig, pid) = (a.EvidenceKey, "analiz", a.Title, a.Finding, a.Significant, a.Pid);
                minute = a.Chart?.Change;
            }
            else if (req.EventId is { } eid)
            {
                var e = c.Events.FirstOrDefault(x => x.Id == eid) ?? throw new KeyNotFoundException($"Kayıt {eid} bulunamadı.");
                (key, kind, title, summary, sig, pid, minute) = ($"event:{e.Tag}", "kayıt", $"{c.ClockAt(e.Minute)} · {e.Source}", e.Message, true, e.Pid, e.Minute);
            }
            else throw new ArgumentException("Delil için bir analiz ya da kayıt seçin.");

            if (inv.Evidence.FirstOrDefault(x => x.Key == key) is { } dup)
                throw new ArgumentException($"Bu bulgu zaten defterde ({dup.Id}).");

            var at = DateTime.UtcNow;
            var item = new EvidenceItem(inv.NextEvidenceId(), key, kind, title, summary, sig, pid, minute, req.AnalysisId, req.EventId,
                (req.Note ?? "").Trim(), at, Investigation.Digest($"{key}|{summary}|{at:O}"));
            inv.Evidence.Add(item);
            inv.Log("delil", $"{item.Id} deftere eklendi: {title} (özet {item.Digest}).");
            return item;
        }
    }

    public void RemoveEvidence(string id, string evidenceId)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            if (inv.Verdict is not null) throw new InvalidOperationException("Hüküm verildi; dosya kapandı.");
            var item = inv.Evidence.FirstOrDefault(e => e.Id == evidenceId) ?? throw new KeyNotFoundException($"{evidenceId} bulunamadı.");
            inv.Evidence.Remove(item);
            inv.Log("delil", $"{item.Id} defterden çıkarıldı.");
        }
    }

    public void Mark(string id, MarkRequest req)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            var p = inv.Index.Get(req.Pid);
            if (req.Mark is "suspect" or "cleared")
            {
                inv.Marks[req.Pid] = req.Mark;
                inv.Log("işaret", $"{p.Name}[{p.Pid}] {(req.Mark == "suspect" ? "şüpheli olarak işaretlendi" : "temize çıkarıldı")}.");
            }
            else if (inv.Marks.Remove(req.Pid))
            {
                inv.Log("işaret", $"{p.Name}[{p.Pid}] işareti kaldırıldı.");
            }
        }
    }

    public void Signal(string id, string key)
    {
        var inv = _store.Get(id);
        lock (inv.Sync) inv.Signals.Add(key);
    }

    public VerdictReport Verdict(string id, VerdictRequest req)
    {
        var inv = _store.Get(id);
        lock (inv.Sync)
        {
            if (inv.Verdict is not null) return inv.Verdict;
            var report = VerdictEvaluator.Evaluate(inv, req);
            inv.Verdict = report;
            inv.Log("hüküm", $"Hüküm: {report.SuspectName}[{report.SuspectPid}] · {report.ChosenMechanism} · {report.Score}/100 ({report.Grade}).");
            return report;
        }
    }
}
