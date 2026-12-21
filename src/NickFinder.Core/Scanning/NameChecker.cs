using System.Net.Http;
using NickFinder.Core.Mojang;

namespace NickFinder.Core.Scanning;

/// <summary>Configurações lidas a cada lote, para que mudanças valham na hora.</summary>
public interface ICheckSettings
{
    /// <summary>Usar a checagem exata (com login) nos nomes provavelmente livres.</summary>
    bool VerifyWithAccount { get; }
    /// <summary>Não consultar de novo nomes verificados há menos de N horas.</summary>
    int CacheHours { get; }
}

/// <summary>Verifica um lote de até 10 nomes: consulta pública e, se houver login, checagem exata.</summary>
public sealed class NameChecker(MojangClient client, ICheckSettings settings)
{
    /// <summary>Mensagens de estado (ex.: aguardando limite da API) para a interface.</summary>
    public event Action<string>? Notice;

    public bool CanVerify => settings.VerifyWithAccount && !string.IsNullOrEmpty(client.AccessToken);

    public async Task<List<(string Name, NameStatus Status)>> CheckBatchAsync(IReadOnlyList<string> names, CancellationToken ct)
    {
        var taken = await RetryAsync(() => client.LookupTakenAsync(names, ct), ct).ConfigureAwait(false);
        var results = names.Select(n => (n, taken.Contains(n) ? NameStatus.Taken : NameStatus.ProbablyAvailable)).ToList();

        if (!CanVerify) return results;

        for (int i = 0; i < results.Count; i++)
        {
            if (results[i].Item2 != NameStatus.ProbablyAvailable) continue;
            try
            {
                var exact = await RetryAsync(() => client.CheckAvailabilityAsync(results[i].n, ct), ct).ConfigureAwait(false);
                if (exact != NameStatus.Error) results[i] = (results[i].n, exact);
            }
            catch (AuthExpiredException ex)
            {
                client.AccessToken = null;
                Notice?.Invoke(ex.Message);
                break;
            }
        }
        return results;
    }

    private async Task<T> RetryAsync<T>(Func<Task<T>> action, CancellationToken ct)
    {
        int failures = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var result = await action().ConfigureAwait(false);
                return result;
            }
            catch (RateLimitedException ex)
            {
                // O limitador já guardou o tempo de espera; a próxima chamada aguarda sozinha.
                Notice?.Invoke(ex.Message);
            }
            catch (Exception ex) when (IsTransient(ex) && !ct.IsCancellationRequested)
            {
                failures++;
                var wait = TimeSpan.FromSeconds(Math.Min(5 * Math.Pow(2, failures - 1), 120));
                Notice?.Invoke($"Falha de conexão ({ex.Message.Split('\n')[0]}). Nova tentativa em {wait.TotalSeconds:0}s.");
                await Task.Delay(wait, ct).ConfigureAwait(false);
            }
        }
    }

    // Erros de rede e 5xx são temporários; um 4xx (exceto 429) não melhora tentando de novo.
    private static bool IsTransient(Exception ex) => ex switch
    {
        HttpRequestException { StatusCode: null } => true,
        HttpRequestException { StatusCode: { } code } => (int)code >= 500,
        TaskCanceledException => true,
        _ => false,
    };
}
