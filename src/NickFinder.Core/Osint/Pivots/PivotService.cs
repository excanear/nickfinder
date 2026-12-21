namespace NickFinder.Core.Osint;

/// <summary>
/// Pivôs de um caso. Nada é investigado automaticamente: as sugestões vêm do que já foi coletado,
/// e cada investigação é disparada pelo usuário e registrada na auditoria.
/// </summary>
public sealed class PivotService(CaseStore store, SiteChecker checker, SiteCatalog catalog)
{
    private HashSet<string>? _platformHosts;
    private HashSet<string> PlatformHosts => _platformHosts ??= PivotDiscovery.PlatformHosts(catalog);

    public string? HibpApiKey { get; set; }

    /// <summary>Sugere pivôs a partir dos perfis analisados. Devolve quantos são novos.</summary>
    public int DiscoverFromProfiles(InvestigationCase @case)
    {
        var existing = store.GetPivots(@case.Id).Select(p => (p.Kind, p.Value)).ToHashSet();
        var leads = PivotDiscovery.FromProfiles(store.GetProfileNodes(@case.Id), PlatformHosts);
        var known = store.GetFindings(@case.Id).Select(f => f.Username.ToLowerInvariant()).ToHashSet();
        var added = 0;
        foreach (var lead in leads)
        {
            if (lead.Kind == PivotKind.Username && known.Contains(lead.Value.ToLowerInvariant())) continue;
            if (existing.Contains((lead.Kind, lead.Value))) continue;
            store.AddPivot(@case.Id, lead.Kind, lead.Value, lead.Source);
            added++;
        }
        if (added > 0) store.Audit(@case.Id, "pivos_sugeridos", $"novos={added}; origem=perfis analisados");
        return added;
    }

    /// <summary>Adiciona um pivô digitado pelo usuário.</summary>
    public Pivot? AddManual(InvestigationCase @case, string text)
    {
        if (PivotText.Classify(text) is not { } parsed) return null;
        var pivot = store.AddPivot(@case.Id, parsed.Kind, parsed.Value, "adicionado manualmente");
        store.Audit(@case.Id, "pivo_adicionado", $"{parsed.Kind.ToDisplay()}={parsed.Value}");
        return pivot;
    }

    public async Task<PivotReport> InvestigateAsync(InvestigationCase @case, Pivot pivot, CancellationToken ct)
    {
        store.Audit(@case.Id, "pivo_investigacao_iniciada", $"{pivot.Kind.ToDisplay()}={pivot.Value}; origem={pivot.Source}");
        var investigator = new PivotInvestigator(checker, bytes => SaveEvidence(@case.Id, bytes), PlatformHosts) { HibpApiKey = HibpApiKey };
        var report = await investigator.InvestigateAsync(pivot.Kind, pivot.Value, ct).ConfigureAwait(false);
        store.SavePivotReport(pivot.Id, report);

        var existing = store.GetPivots(@case.Id).Select(p => (p.Kind, p.Value)).ToHashSet();
        var newLeads = report.Leads.Where(l => !existing.Contains((l.Kind, l.Value))).ToList();
        foreach (var lead in newLeads) store.AddPivot(@case.Id, lead.Kind, lead.Value, lead.Source);

        store.Audit(@case.Id, "pivo_investigado",
            $"{pivot.Kind.ToDisplay()}={pivot.Value}; fontes=" +
            string.Join(", ", report.Sources.Select(s => $"{s.Name} http={s.Status} sha256={s.Sha256 ?? "-"}")) +
            $"; novos_pivos={newLeads.Count}");
        return report;
    }

    private string SaveEvidence(long caseId, byte[] bytes)
    {
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();
        return store.SavePivotEvidence(caseId, bytes, sha);
    }
}
