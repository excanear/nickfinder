using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;

namespace NickFinder.Core.Mojang;

public sealed class RateLimitedException(TimeSpan wait) : Exception($"Limite da API atingido. Aguardando {wait.TotalSeconds:0}s.")
{
    public TimeSpan Wait { get; } = wait;
}

public sealed class AuthExpiredException() : Exception("A sessão da conta Microsoft expirou. Entre novamente.");

/// <summary>Acesso às APIs públicas e autenticadas da Mojang.</summary>
public sealed class MojangClient
{
    public const int BulkLimit = 10;

    private const string BulkUrl = "https://api.minecraftservices.com/minecraft/profile/lookup/bulk/byname";
    private const string BulkFallbackUrl = "https://api.mojang.com/profiles/minecraft";
    private const string AvailableUrl = "https://api.minecraftservices.com/minecraft/profile/name/{0}/available";

    private readonly HttpClient _http;

    public MojangClient(HttpClient? http = null)
    {
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        if (!_http.DefaultRequestHeaders.UserAgent.Any())
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("NickFinder/1.0");
    }

    public RateLimiter PublicLimiter { get; } = new(60);
    public RateLimiter AuthLimiter { get; } = new(20);

    /// <summary>Token Bearer do Minecraft. Quando preenchido, a checagem exata fica disponível.</summary>
    public string? AccessToken { get; set; }

    /// <summary>
    /// Consulta até 10 nomes de uma vez. Retorna os nomes (em minúsculas) que já têm dono.
    /// Os que não voltam não estão em uso por nenhuma conta.
    /// </summary>
    public async Task<HashSet<string>> LookupTakenAsync(IReadOnlyCollection<string> names, CancellationToken ct)
    {
        if (names.Count is 0 or > BulkLimit)
            throw new ArgumentException($"Envie de 1 a {BulkLimit} nomes.", nameof(names));

        await PublicLimiter.WaitAsync(ct).ConfigureAwait(false);
        using var response = await PostBulkAsync(BulkUrl, names, ct).ConfigureAwait(false);

        HttpResponseMessage final = response;
        HttpResponseMessage? fallback = null;
        try
        {
            if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed || (int)response.StatusCode >= 500)
            {
                fallback = await PostBulkAsync(BulkFallbackUrl, names, ct).ConfigureAwait(false);
                final = fallback;
            }

            if (final.StatusCode == HttpStatusCode.TooManyRequests)
                throw new RateLimitedException(PublicLimiter.ReportTooManyRequests(RetryAfter(final)));

            final.EnsureSuccessStatusCode();
            PublicLimiter.ReportSuccess();

            var profiles = await final.Content.ReadFromJsonAsync<List<Profile>>(ct).ConfigureAwait(false) ?? [];
            return profiles
                .Where(p => !string.IsNullOrEmpty(p.Name))
                .Select(p => p.Name!.ToLowerInvariant())
                .ToHashSet(StringComparer.Ordinal);
        }
        finally
        {
            fallback?.Dispose();
        }
    }

    /// <summary>Checagem exata (precisa de login): diz se o nome está livre, em uso ou bloqueado.</summary>
    public async Task<NameStatus> CheckAvailabilityAsync(string name, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(AccessToken)) throw new InvalidOperationException("Entre com a conta Microsoft primeiro.");

        await AuthLimiter.WaitAsync(ct).ConfigureAwait(false);
        using var request = new HttpRequestMessage(HttpMethod.Get, string.Format(AvailableUrl, Uri.EscapeDataString(name)));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", AccessToken);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
            throw new RateLimitedException(AuthLimiter.ReportTooManyRequests(RetryAfter(response)));
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new AuthExpiredException();

        response.EnsureSuccessStatusCode();
        AuthLimiter.ReportSuccess();

        var body = await response.Content.ReadFromJsonAsync<AvailabilityResponse>(ct).ConfigureAwait(false);
        return body?.Status?.ToUpperInvariant() switch
        {
            "AVAILABLE" => NameStatus.Available,
            "DUPLICATE" => NameStatus.Taken,
            "NOT_ALLOWED" => NameStatus.Blocked,
            _ => NameStatus.Error,
        };
    }

    /// <summary>Nome do perfil Minecraft da conta conectada (ou null se a conta não tiver perfil).</summary>
    public async Task<string?> GetOwnProfileNameAsync(CancellationToken ct)
    {
        if (string.IsNullOrEmpty(AccessToken)) return null;
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.minecraftservices.com/minecraft/profile");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", AccessToken);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new AuthExpiredException();
        if (!response.IsSuccessStatusCode) return null;
        var profile = await response.Content.ReadFromJsonAsync<Profile>(ct).ConfigureAwait(false);
        return profile?.Name;
    }

    private Task<HttpResponseMessage> PostBulkAsync(string url, IReadOnlyCollection<string> names, CancellationToken ct) =>
        _http.PostAsJsonAsync(url, names, ct);

    private static TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        var ra = response.Headers.RetryAfter;
        if (ra?.Delta is { } delta) return delta;
        if (ra?.Date is { } date) return date - DateTimeOffset.UtcNow;
        return null;
    }

    private sealed class Profile
    {
        [JsonPropertyName("id")] public string? Id { get; set; }
        [JsonPropertyName("name")] public string? Name { get; set; }
    }

    private sealed class AvailabilityResponse
    {
        [JsonPropertyName("status")] public string? Status { get; set; }
    }
}
