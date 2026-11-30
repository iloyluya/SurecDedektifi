using SurecDedektifi.Domain;

namespace SurecDedektifi.Forensics;

public sealed record TreeNode(
    string Key,
    int Pid,
    int Ppid,
    string Name,
    string User,
    string Cmd,
    int Depth,
    int Start,
    int? ExitAt,
    int? ReapedAt,
    bool Kernel,
    int? OriginalPpid,
    int? ReparentedAt,
    int Descendants,
    double?[] Cpu,
    double?[] Rss,
    bool Aggregate,
    int Count,
    int[] SamplePids,
    int[]? Present,
    int[]? Zombie,
    int? Generations,
    string? AggregateNote,
    List<TreeNode> Children);

/// <summary>
/// Soruşturma panosu için süreç ağacı. Binlerce süreç okunabilir kalsın diye iki indirgeme uygular:
/// 1) Homojen soy: bir sürecin tüm torunları aynı adı taşıyorsa ve sayıları eşiği aşıyorsa
///    (fork bombası) alt ağaç tek bir "kuşak özeti" düğümüne katlanır.
/// 2) Aynı adlı yaprak kardeşler (ör. yüzlerce 'convert' ya da 'svchost') tek bir grup düğümünde toplanır.
/// Katlanan düğümler zamana bağlı varlık/zombi sayılarını taşır; pano zaman kaydırıcısıyla bunları gösterir.
/// </summary>
public sealed class ProcessTreeBuilder
{
    const int HomogeneousThreshold = 12;
    const int SiblingThreshold = 6;

    readonly ProcessIndex _ix;

    public ProcessTreeBuilder(ProcessIndex ix) => _ix = ix;

    public List<TreeNode> Build() => _ix.Roots().OrderBy(r => r.Pid).Select(r => BuildNode(r, 0)).ToList();

    TreeNode BuildNode(ProcessRecord p, int depth)
    {
        var desc = _ix.Descendants(p.Pid);
        var kids = new List<TreeNode>();

        if (desc.Count >= HomogeneousThreshold && desc.All(d => d.Name == p.Name))
        {
            kids.Add(Collapse(p, desc, depth + 1));
        }
        else
        {
            var children = _ix.Children(p.Pid).OrderBy(c => c.Start).ThenBy(c => c.Pid).ToList();
            var leafGroups = children
                .Where(c => _ix.Children(c.Pid).Count == 0)
                .GroupBy(c => c.Name)
                .Where(g => g.Count() > SiblingThreshold)
                .ToDictionary(g => g.Key, g => g.ToList());

            var emitted = new HashSet<string>();
            foreach (var c in children)
            {
                if (leafGroups.TryGetValue(c.Name, out var group) && _ix.Children(c.Pid).Count == 0)
                {
                    if (emitted.Add(c.Name)) kids.Add(Group(p, group, depth + 1));
                    continue;
                }
                kids.Add(BuildNode(c, depth + 1));
            }
        }

        return new TreeNode(
            $"p{p.Pid}", p.Pid, p.Ppid, p.Name, p.User, p.Cmdline, depth, p.Start, p.ExitAt, p.ReapedAt,
            p.KernelThread, p.OriginalPpid, p.ReparentedAt, desc.Count,
            SeriesMath.ToNullable(p.Cpu), SeriesMath.ToNullable(p.Rss),
            false, 1, new[] { p.Pid }, null, null, null, null, kids);
    }

    TreeNode Collapse(ProcessRecord root, List<ProcessRecord> members, int depth)
    {
        int generations = members.Max(m => _ix.DepthOf(m.Pid)) - _ix.DepthOf(root.Pid);
        var (present, zombie) = Counts(members);
        return new TreeNode(
            $"soy{root.Pid}", members[0].Pid, root.Pid, root.Name, members[0].User, members[0].Cmdline, depth,
            members.Min(m => m.Start), null, null, false, null, null, 0,
            Array.Empty<double?>(), Array.Empty<double?>(),
            true, members.Count, members.Take(6).Select(m => m.Pid).ToArray(), present, zombie, generations,
            $"{root.Name} kendi kopyalarını başlatıyor: {generations} kuşak, {members.Count} süreç", new List<TreeNode>());
    }

    TreeNode Group(ProcessRecord parent, List<ProcessRecord> members, int depth)
    {
        var (present, zombie) = Counts(members);
        var first = members[0];
        return new TreeNode(
            $"grp{parent.Pid}:{first.Name}", first.Pid, parent.Pid, first.Name, first.User, first.Cmdline, depth,
            members.Min(m => m.Start), null, null, first.KernelThread, null, null, 0,
            Array.Empty<double?>(), Array.Empty<double?>(),
            true, members.Count, members.Take(6).Select(m => m.Pid).ToArray(), present, zombie, null,
            $"{members.Count} kardeş '{first.Name}' süreci tek grupta gösteriliyor", new List<TreeNode>());
    }

    (int[] Present, int[] Zombie) Counts(List<ProcessRecord> members)
    {
        var present = new int[_ix.Samples];
        var zombie = new int[_ix.Samples];
        foreach (var m in members)
            for (int t = 0; t < _ix.Samples; t++)
            {
                var st = m.StateAt(t);
                if (st == ProcState.Alive) present[t]++;
                else if (st == ProcState.Zombie) { present[t]++; zombie[t]++; }
            }
        return (present, zombie);
    }
}
