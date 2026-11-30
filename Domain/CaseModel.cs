namespace SurecDedektifi.Domain;

/// <summary>Bir sürecin belirli bir andaki çekirdek durumu.</summary>
public enum ProcState { Absent, Alive, Zombie }

/// <summary>Hüküm formundaki kök neden seçenekleri. Bazıları bilinçli çeldiricidir.</summary>
public enum Mechanism
{
    MemoryLeak,
    ForkBomb,
    ZombieAccumulation,
    Masquerade,
    CpuRunaway,
    DiskIoSaturation,
    ScheduledJobOverload,
}

public static class MechanismText
{
    public static string Label(Mechanism m) => m switch
    {
        Mechanism.MemoryLeak => "Bellek sızıntısı",
        Mechanism.ForkBomb => "Kontrolsüz süreç çoğalması (fork bombası)",
        Mechanism.ZombieAccumulation => "Zombi birikimi: ebeveyn çocuklarını toplamıyor (wait)",
        Mechanism.Masquerade => "Kılık değiştirmiş yetkisiz süreç",
        Mechanism.CpuRunaway => "Sonsuz döngü / işlemci kilitlenmesi",
        Mechanism.DiskIoSaturation => "Disk G/Ç doygunluğu",
        Mechanism.ScheduledJobOverload => "Zamanlanmış işin aşırı yükü",
        _ => m.ToString(),
    };
}

/// <summary>
/// Adli kayıttaki tek bir süreç. Telemetri dakikalık örneklerdir; süreç yokken NaN.
/// ExitAt: sürecin çalışmayı bıraktığı an. ReapedAt: ebeveynin wait() ile kaydı topladığı an.
/// İkisi arasındaki aralık zombi (defunct) durumudur.
/// </summary>
public sealed class ProcessRecord
{
    public required int Pid { get; init; }
    public required int Ppid { get; set; }
    public required string Name { get; init; }
    public required string User { get; init; }
    public int Uid { get; init; }
    public string Cmdline { get; init; } = "";
    public string Exe { get; init; } = "";
    public string Cwd { get; init; } = "/";
    public int Threads { get; init; } = 1;
    public int OomScoreAdj { get; init; }
    public string[] OpenFiles { get; init; } = Array.Empty<string>();
    public string[] Net { get; init; } = Array.Empty<string>();
    public bool KernelThread { get; init; }

    /// <summary>Ebeveyni öldüğü için init'e (pid 1) devredilen yetim süreçte asıl ebeveyn ve devir anı.</summary>
    public int? OriginalPpid { get; set; }
    public int? ReparentedAt { get; set; }

    public required int Start { get; init; }
    public int? ExitAt { get; set; }
    public int? ReapedAt { get; set; }
    public int? ExitCode { get; set; }
    public string? ExitSignal { get; set; }

    public required double[] Cpu { get; init; }
    public required double[] Rss { get; init; }

    public ProcState StateAt(int t)
    {
        if (t < Start) return ProcState.Absent;
        if (ExitAt is null || t < ExitAt) return ProcState.Alive;
        if (ReapedAt is null || t < ReapedAt) return ProcState.Zombie;
        return ProcState.Absent;
    }

    public bool PresentAt(int t) => StateAt(t) != ProcState.Absent;
}

/// <summary>Günlük, çekirdek ya da denetim (audit) kaydından tek bir satır.</summary>
public sealed record CaseEvent(int Id, int Minute, string Source, string Message, int? Pid, string Tag);

public sealed record CaseSolution(
    int SuspectPid,
    int[] PartialPids,
    Mechanism Mechanism,
    IReadOnlyDictionary<string, double> KeyEvidence,
    IReadOnlyDictionary<string, string> KeyExplanations,
    IReadOnlyDictionary<string, string> Misleading,
    string Narrative);

public sealed class CaseFile
{
    public required string Id { get; init; }
    public required string Code { get; init; }
    public required string Title { get; init; }
    public required string Host { get; init; }
    public required string Os { get; init; }
    public required string Brief { get; init; }
    public required string ReportedBy { get; init; }
    public required string[] Symptoms { get; init; }
    public required string Difficulty { get; init; }
    public bool IsTraining { get; init; }
    public bool IsLive { get; init; }

    /// <summary>Örnek 0'ın saat değeri ve örnekler arası saniye (vakalarda 60, canlı kayıtta 0,5).</summary>
    public required TimeOnly Clock0 { get; init; }
    public double SampleSeconds { get; init; } = 60;
    public required int Samples { get; init; }
    public int IncidentAt { get; init; }

    public required List<ProcessRecord> Processes { get; init; }
    public required List<CaseEvent> Events { get; init; }
    public required double MemTotalMb { get; init; }
    public required int Cores { get; init; }
    public required double[] MemFree { get; init; }
    public required double[] Load { get; init; }
    public required double[] ProcCount { get; init; }
    public CaseSolution? Solution { get; init; }

    Dictionary<int, ProcessRecord>? _byPid;
    public ProcessRecord? Find(int pid) =>
        (_byPid ??= Processes.ToDictionary(p => p.Pid)).GetValueOrDefault(pid);

    public string ClockAt(int sample) =>
        Clock0.Add(TimeSpan.FromSeconds(sample * SampleSeconds)).ToString(SampleSeconds < 1 ? "HH:mm:ss.f" : SampleSeconds < 60 ? "HH:mm:ss" : "HH:mm");
}
