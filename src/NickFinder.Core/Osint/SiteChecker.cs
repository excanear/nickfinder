using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using NickFinder.Core.Mojang;

namespace NickFinder.Core.Osint;

public enum FindingStatus
{
    /// <summary>A conta existe (as regras de "existe" do catálogo bateram).</summary>
    Found = 1,
    /// <summary>A conta não existe (as regras de "não existe" bateram).</summary>
    NotFound = 2,
    /// <summary>A resposta não bateu com nenhuma regra (bloqueio anti-bot, layout mudou, etc.).</summary>
    Inconclusive = 3,
    /// <summary>Falha de rede ou tempo esgotado.</summary>
    Error = 4,
}

public sealed record SiteCheckResult(
    SiteDefinition Site,
    string Username,
    FindingStatus Status,
    int HttpCode,
    string CheckUrl,
    string ProfileUrl,
    string? Sha256,
    byte[]? Body,
    DateTimeOffset CheckedAtUtc,
    string? Error);

/// <summary>
/// Verifica se um username existe num site, seguindo as regras do catálogo.
/// Respeita um limite de requisições por domínio e um teto de conexões simultâneas.
/// </summary>
public sealed class SiteChecker
{
    private const int MaxBodyBytes = 3 * 1024 * 1024;
    private const string UserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private readonly HttpClient _http;
    private readonly MojangClient _mojang;
    private readonly ConcurrentDictionary<string, RateLimiter> _hostLimiters = new(StringComparer.OrdinalIgnoreCase);

    public SiteChecker(MojangClient mojang, HttpClient? http = null)
    {
        _mojang = mojang;
        _http = http ?? CreateHttpClient();
    }

    /// <summary>Requisições por minuto para cada domínio.</summary>
    public double PerHostRequestsPerMinute { get; set; } = 30;

    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);

    public static HttpClient CreateHttpClient()
    {
        var handler = new HttpClientHandler
        {
            // O catálogo usa o próprio redirecionamento (301/302) como sinal; não seguir.
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All,
            UseCookies = false,
        };
        var http = new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        http.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8");
        http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.8");
        return http;
    }

    public async Task<SiteCheckResult> CheckAsync(SiteDefinition site, string username, CancellationToken ct)
    {
        if (site.BuiltIn) return await CheckMinecraftAsync(site, username, ct).ConfigureAwait(false);

        var url = site.CheckUrl(username);
        var profile = site.ProfileUrl(username);
        try
        {
            var host = new Uri(url).Host;
            var limiter = _hostLimiters.GetOrAdd(host, _ => new RateLimiter(PerHostRequestsPerMinute));
            limiter.RequestsPerMinute = PerHostRequestsPerMinute;
            await limiter.WaitAsync(ct).ConfigureAwait(false);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(Timeout);

            using var request = new HttpRequestMessage(site.PostBody is null ? HttpMethod.Get : HttpMethod.Post, url);
            if (site.PostBody is not null)
            {
                var body = site.PostBody.Replace("{account}", site.AccountFor(username));
                var contentType = site.Headers?.GetValueOrDefault("Content-Type") ?? "application/x-www-form-urlencoded";
                request.Content = new StringContent(body, Encoding.UTF8);
                request.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(contentType);
            }
            if (site.Headers is not null)
            {
                foreach (var (key, value) in site.Headers)
                {
                    if (key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) continue;
                    request.Headers.Remove(key);
                    request.Headers.TryAddWithoutValidation(key, value);
                }
            }

            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            var bytes = await ReadLimitedAsync(response.Content, timeout.Token).ConfigureAwait(false);
            var text = Encoding.UTF8.GetString(bytes);
            var code = (int)response.StatusCode;

            return new SiteCheckResult(site, username, Classify(site, code, text), code, url, profile,
                Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), bytes, DateTimeOffset.UtcNow, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or UriFormatException or IOException)
        {
            var message = ex is OperationCanceledException ? "Tempo esgotado" : ex.Message.Split('\n')[0];
            return new SiteCheckResult(site, username, FindingStatus.Error, 0, url, profile, null, null, DateTimeOffset.UtcNow, message);
        }
    }

    /// <summary>Resposta de uma requisição de pivô: código HTTP, corpo e URL final.</summary>
    public sealed record FetchResult(int Status, byte[] Body, string FinalUrl);

    /// <summary>
    /// GET público respeitando o limite por domínio. Segue até 3 redirecionamentos.
    /// Devolve null em falha de rede; códigos de erro HTTP voltam no resultado.
    /// </summary>
    public async Task<FetchResult?> FetchAsync(string url, IReadOnlyDictionary<string, string>? headers, CancellationToken ct,
        int maxBytes = 3 * 1024 * 1024)
    {
        try
        {
            var current = new Uri(url);
            for (var hop = 0; hop < 4; hop++)
            {
                var limiter = _hostLimiters.GetOrAdd(current.Host, _ => new RateLimiter(PerHostRequestsPerMinute));
                await limiter.WaitAsync(ct).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(Timeout * 2);
                using var request = new HttpRequestMessage(HttpMethod.Get, current);
                if (headers is not null)
                    foreach (var (key, value) in headers)
                    {
                        request.Headers.Remove(key);
                        request.Headers.TryAddWithoutValidation(key, value);
                    }
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
                var code = (int)response.StatusCode;
                if (code is >= 300 and < 400 && response.Headers.Location is { } next)
                {
                    current = next.IsAbsoluteUri ? next : new Uri(current, next);
                    if (current.Scheme != Uri.UriSchemeHttps && current.Scheme != Uri.UriSchemeHttp) return null;
                    continue;
                }
                if (response.Content.Headers.ContentLength is > 0 and var len && len > maxBytes * 4L) return new FetchResult(code, [], current.ToString());
                var bytes = await ReadLimitedAsync(response.Content, timeout.Token).ConfigureAwait(false);
                return new FetchResult(code, bytes, current.ToString());
            }
            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or UriFormatException or IOException)
        {
            return null;
        }
    }

    /// <summary>Baixa um arquivo público (ex.: foto de perfil). Null se falhar ou passar do tamanho máximo.</summary>
    public async Task<byte[]?> GetBytesAsync(string url, CancellationToken ct, int maxBytes = 2 * 1024 * 1024)
    {
        var result = await FetchAsync(url, null, ct).ConfigureAwait(false);
        if (result is null || result.Status is < 200 or >= 300) return null;
        return result.Body.Length is 0 || result.Body.Length >= maxBytes ? null : result.Body;
    }

    /// <summary>Mesma regra do WhatsMyName: código e texto precisam bater.</summary>
    public static FindingStatus Classify(SiteDefinition site, int code, string body)
    {
        if (code == site.ExistsCode && body.Contains(site.ExistsString, StringComparison.Ordinal))
            return FindingStatus.Found;
        if (code == site.MissingCode && body.Contains(site.MissingString, StringComparison.Ordinal))
            return FindingStatus.NotFound;
        if (code == site.MissingCode && site.MissingCode != site.ExistsCode)
            return FindingStatus.NotFound;
        return FindingStatus.Inconclusive;
    }

    private async Task<SiteCheckResult> CheckMinecraftAsync(SiteDefinition site, string username, CancellationToken ct)
    {
        var profile = site.ProfileUrl(username);
        if (!Names.Charsets.IsValidName(username))
            return new SiteCheckResult(site, username, FindingStatus.NotFound, 0, site.UriCheck, profile, null, null, DateTimeOffset.UtcNow,
                "Nome inválido para o Minecraft");
        try
        {
            var taken = await _mojang.LookupTakenAsync([username.ToLowerInvariant()], ct).ConfigureAwait(false);
            var found = taken.Contains(username.ToLowerInvariant());
            var evidence = Encoding.UTF8.GetBytes($"{{\"lookup\":\"{username}\",\"taken\":{(found ? "true" : "false")}}}");
            return new SiteCheckResult(site, username, found ? FindingStatus.Found : FindingStatus.NotFound, 200, site.UriCheck, profile,
                Convert.ToHexString(SHA256.HashData(evidence)).ToLowerInvariant(), evidence, DateTimeOffset.UtcNow, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new SiteCheckResult(site, username, FindingStatus.Error, 0, site.UriCheck, profile, null, null, DateTimeOffset.UtcNow,
                ex.Message.Split('\n')[0]);
        }
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length >= MaxBodyBytes) break;
        }
        return buffer.ToArray();
    }
}
