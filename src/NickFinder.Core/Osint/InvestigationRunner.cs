namespace NickFinder.Core.Osint;

public sealed record InvestigationRequest(
    IReadOnlyList<string> Usernames,
    IReadOnlyList<SiteDefinition> Sites,
    bool KeepEvidence);

public sealed record InvestigationProgress(int Done, int Total, Finding? Latest, bool Analyzing = false);

/// <summary>Executa as verificações de um caso (usernames × sites) em paralelo, salvando tudo no caso.</summary>
public sealed class InvestigationRunner(CaseStore store, SiteChecker checker, ProfileAnalyzer? analyzer = null)
{
    /// <summary>Resultado da correlação, quando houve análise de perfis.</summary>
    public CorrelationResult? Correlation { get; private set; }

    public int MaxParallel { get; set; } = 12;

    public async Task RunAsync(InvestigationCase @case, InvestigationRequest request, IProgress<InvestigationProgress> progress, CancellationToken ct)
    {
        var jobs = request.Usernames.SelectMany(u => request.Sites.Select(s => (User: u, Site: s))).ToList();
        store.Audit(@case.Id, "verificacao_iniciada",
            $"usernames={string.Join(",", request.Usernames)}; sites={request.Sites.Count}; verificacoes={jobs.Count}; evidencias={(request.KeepEvidence ? "sim" : "nao")}");

        int done = 0, found = 0, notFound = 0, inconclusive = 0, errors = 0;
        var foundBodies = new System.Collections.Concurrent.ConcurrentDictionary<long, byte[]>();
        using var gate = new SemaphoreSlim(MaxParallel);
        try
        {
            var tasks = jobs.Select(async job =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var result = await checker.CheckAsync(job.Site, job.User, ct).ConfigureAwait(false);
                    var finding = store.SaveFinding(@case.Id, result, request.KeepEvidence && result.Status is FindingStatus.Found or FindingStatus.Inconclusive);
                    switch (result.Status)
                    {
                        case FindingStatus.Found:
                            Interlocked.Increment(ref found);
                            if (result.Body is { } body) foundBodies[finding.Id] = body;
                            store.Audit(@case.Id, "conta_encontrada", $"{job.Site.Name}; {job.User}; {result.ProfileUrl}; http={result.HttpCode}; sha256={result.Sha256}");
                            break;
                        case FindingStatus.NotFound: Interlocked.Increment(ref notFound); break;
                        case FindingStatus.Inconclusive: Interlocked.Increment(ref inconclusive); break;
                        default: Interlocked.Increment(ref errors); break;
                    }
                    progress.Report(new InvestigationProgress(Interlocked.Increment(ref done), jobs.Count, finding));
                }
                finally
                {
                    gate.Release();
                }
            }).ToList();

            await Task.WhenAll(tasks).ConfigureAwait(false);
            store.Audit(@case.Id, "verificacao_concluida",
                $"encontradas={found}; nao_encontradas={notFound}; inconclusivas={inconclusive}; erros={errors}");

            if (analyzer is not null)
            {
                var analysisProgress = new Progress<AnalysisProgress>(p => progress.Report(new InvestigationProgress(p.Done, p.Total, null, true)));
                Correlation = await analyzer.AnalyzeAsync(@case, foundBodies, request.KeepEvidence, analysisProgress, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            store.Audit(@case.Id, "verificacao_interrompida", $"feitas={done} de {jobs.Count}; encontradas={found}");
            throw;
        }
    }
}
