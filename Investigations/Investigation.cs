using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using SurecDedektifi.Domain;
using SurecDedektifi.Forensics;

namespace SurecDedektifi.Investigations;

public sealed record EvidenceItem(
    string Id, string Key, string Kind, string Title, string Summary, bool Significant,
    int? Pid, int? Minute, string? AnalysisId, int? EventId, string Note, DateTime AddedAt, string Digest);

public sealed record JournalEntry(DateTime At, string Kind, string Text);

/// <summary>
/// Açık bir soruşturma: incelenen süreçler, çalıştırılan analizler, delil defteri ve işlem günlüğü.
/// Her delil kaydına içeriğinden türetilmiş bir SHA-256 özeti eklenir (delil zinciri / bütünlük).
/// </summary>
public sealed class Investigation
{
    public required string Id { get; init; }
    public required CaseFile Case { get; init; }
    public required ProcessIndex Index { get; init; }
    public required AnalysisEngine Engine { get; init; }
    public DateTime OpenedAt { get; } = DateTime.UtcNow;

    public object Sync { get; } = new();
    public List<AnalysisResult> Analyses { get; } = new();
    public List<EvidenceItem> Evidence { get; } = new();
    public List<JournalEntry> Journal { get; } = new();
    public HashSet<int> Inspected { get; } = new();
    public HashSet<string> Signals { get; } = new();
    public Dictionary<int, string> Marks { get; } = new();
    public List<Indicator>? ScanResult { get; set; }
    public List<TreeNode>? Tree { get; set; }
    public VerdictReport? Verdict { get; set; }

    int _analysisSeq;
    int _evidenceSeq;

    public string NextAnalysisId() => $"A-{++_analysisSeq:000}";
    public string NextEvidenceId() => $"D-{++_evidenceSeq:00}";

    public void Log(string kind, string text) => Journal.Add(new JournalEntry(DateTime.UtcNow, kind, text));

    public static string Digest(string content)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        return Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }
}

public sealed class InvestigationStore
{
    readonly ConcurrentDictionary<string, Investigation> _items = new();

    public Investigation Open(CaseFile c)
    {
        var ix = new ProcessIndex(c);
        var inv = new Investigation
        {
            Id = Guid.NewGuid().ToString("N")[..10],
            Case = c,
            Index = ix,
            Engine = new AnalysisEngine(ix),
        };
        inv.Log("dosya", $"{c.Code} '{c.Title}' soruşturma dosyası açıldı.");
        _items[inv.Id] = inv;
        return inv;
    }

    public Investigation Get(string id) =>
        _items.TryGetValue(id, out var inv) ? inv : throw new KeyNotFoundException("Soruşturma bulunamadı. Sunucu yeniden başlatılmış olabilir; dosyayı yeniden açın.");
}
