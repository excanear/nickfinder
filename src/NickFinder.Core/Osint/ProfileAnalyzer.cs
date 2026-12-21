using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace NickFinder.Core.Osint;

/// <summary>Hash perceptivo de imagem (64 bits). Implementado na camada do app, que tem os decodificadores do Windows.</summary>
public interface IImageHasher
{
    /// <summary>Devolve null se a imagem não puder ser lida.</summary>
    ulong? Hash(byte[] image);
}

public sealed record AnalysisProgress(int Done, int Total);

/// <summary>
/// Extrai os dados de perfil das contas encontradas, baixa as fotos públicas e grava tudo no caso.
/// Depois a correlação é recalculada a partir do que ficou salvo.
/// </summary>
public sealed class ProfileAnalyzer(CaseStore store, SiteChecker checker, IImageHasher? hasher)
{
    public const int MinAvatarBytes = 1536;

    public int MaxParallel { get; set; } = 8;

    /// <param name="bodies">Respostas ainda em memória (da verificação que acabou de rodar); o resto vem dos arquivos de evidência.</param>
    public async Task<CorrelationResult> AnalyzeAsync(
        InvestigationCase @case,
        IReadOnlyDictionary<long, byte[]>? bodies,
        bool keepEvidence,
        IProgress<AnalysisProgress>? progress,
        CancellationToken ct)
    {
        var found = store.GetFindings(@case.Id).Where(f => f.Status == FindingStatus.Found).ToList();
        store.Audit(@case.Id, "analise_iniciada", $"contas={found.Count}");

        var done = 0;
        var withData = 0;
        var avatars = 0;
        var avatarCache = new ConcurrentDictionary<string, Task<byte[]?>>();
        using var gate = new SemaphoreSlim(MaxParallel);

        var tasks = found.Select(async f =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var body = bodies?.GetValueOrDefault(f.Id) ?? ReadEvidence(f);
                var meta = body is null ? ProfileMetadata.Empty : MetadataExtractor.Extract(body, f.CheckUrl, f.Site, f.Username);

                string? sha = null, path = null;
                ulong? hash = null;
                if (meta.AvatarUrl is { } avatarUrl)
                {
                    var bytes = await avatarCache.GetOrAdd(avatarUrl, u => checker.GetBytesAsync(u, ct)).ConfigureAwait(false);
                    // Imagens minúsculas são quase sempre avatares gerados (letra, ícone padrão) e
                    // dariam falsas coincidências. Conteúdo que não decodifica como imagem também fica de fora.
                    if (bytes is { Length: >= MinAvatarBytes })
                    {
                        hash = hasher?.Hash(bytes);
                        if (hasher is null || hash is not null)
                        {
                            sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                            if (keepEvidence) path = store.SaveAvatarEvidence(@case.Id, bytes, sha);
                            Interlocked.Increment(ref avatars);
                        }
                    }
                }

                store.SaveProfile(@case.Id, new CaseStore.StoredProfile(f.Id, meta, sha, hash, path));
                if (meta.HasAny)
                {
                    Interlocked.Increment(ref withData);
                    store.Audit(@case.Id, "perfil_extraido",
                        $"{f.Site}; {f.Username}; nome={meta.DisplayName ?? "-"}; links={meta.Links.Count}; foto_sha256={sha ?? "-"}");
                }
            }
            finally
            {
                gate.Release();
                progress?.Report(new AnalysisProgress(Interlocked.Increment(ref done), found.Count));
            }
        }).ToList();

        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            store.Audit(@case.Id, "analise_interrompida", $"feitas={done} de {found.Count}");
            throw;
        }

        var result = Correlator.Correlate(store.GetProfileNodes(@case.Id));
        store.Audit(@case.Id, "correlacao_calculada",
            $"perfis_com_dados={withData}; fotos={avatars}; sinais={result.Signals.Count}; identidades={result.Identities.Count}; " +
            string.Join(" ", result.Identities.Select(i => $"[{i.Number}: {i.Label}, {i.Members.Count} contas]")));
        return result;
    }

    /// <summary>Só usa o arquivo de evidência se ele ainda tiver o mesmo SHA-256 registrado na coleta.</summary>
    private byte[]? ReadEvidence(Finding f)
    {
        if (f.EvidencePath is not { } p || !File.Exists(p)) return null;
        var bytes = File.ReadAllBytes(p);
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (sha == f.Sha256) return bytes;
        store.Audit(f.CaseId, "evidencia_alterada", $"{f.Site}; {f.Username}; esperado={f.Sha256}; encontrado={sha}; arquivo ignorado");
        return null;
    }
}
