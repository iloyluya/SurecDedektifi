using SurecDedektifi.Forensics;
using SurecDedektifi.Investigations;

namespace SurecDedektifi.Api;

public sealed record OpenRequest(string CaseId);

/// <summary>
/// Kaynak odaklı REST yüzeyi: vakalar, soruşturmalar ve soruşturmanın alt kaynakları
/// (süreçler, analizler, deliller, işaretler, hüküm).
/// </summary>
public static class InvestigationApi
{
    public static void MapInvestigationApi(this WebApplication app)
    {
        app.MapGet("/api/cases", (InvestigationService s) => s.Cases());

        var inv = app.MapGroup("/api/investigations");
        inv.MapPost("/", (OpenRequest r, InvestigationService s) => s.Open(r.CaseId));
        inv.MapPost("/live", (InvestigationService s, CancellationToken ct) => s.OpenLive(ct));
        inv.MapGet("/{id}", (string id, InvestigationService s) => s.Get(id));
        inv.MapGet("/{id}/processes/{pid:int}", (string id, int pid, InvestigationService s) => s.Inspect(id, pid));
        inv.MapPost("/{id}/analyses", (string id, AnalysisRequest r, InvestigationService s) => s.Analyze(id, r));
        inv.MapPost("/{id}/scan", (string id, InvestigationService s) => s.Scan(id));
        inv.MapPost("/{id}/evidence", (string id, EvidenceRequest r, InvestigationService s) => s.AddEvidence(id, r));
        inv.MapDelete("/{id}/evidence/{evidenceId}", (string id, string evidenceId, InvestigationService s) =>
        {
            s.RemoveEvidence(id, evidenceId);
            return Results.NoContent();
        });
        inv.MapPost("/{id}/marks", (string id, MarkRequest r, InvestigationService s) =>
        {
            s.Mark(id, r);
            return Results.NoContent();
        });
        inv.MapPost("/{id}/signals", (string id, SignalRequest r, InvestigationService s) =>
        {
            s.Signal(id, r.Key);
            return Results.NoContent();
        });
        inv.MapPost("/{id}/verdict", (string id, VerdictRequest r, InvestigationService s) => s.Verdict(id, r));
    }

    /// <summary>Alan hatalarını okunabilir JSON yanıtlarına çevirir.</summary>
    public static void UseForensicErrors(this WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            try
            {
                await next();
            }
            catch (Exception ex) when (!ctx.Response.HasStarted && ex is KeyNotFoundException or ArgumentException or InvalidOperationException)
            {
                ctx.Response.StatusCode = ex is KeyNotFoundException ? 404 : 400;
                await ctx.Response.WriteAsJsonAsync(new { message = ex.Message });
            }
        });
    }
}
