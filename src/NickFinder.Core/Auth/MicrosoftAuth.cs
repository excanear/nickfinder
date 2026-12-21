using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NickFinder.Core.Auth;

public sealed record DeviceCodeInfo(string UserCode, string VerificationUri, string Message, string DeviceCode, int Interval, DateTimeOffset ExpiresAt);

public sealed record MinecraftSession(string AccessToken, DateTimeOffset ExpiresAt, string? MicrosoftRefreshToken);

public sealed class AuthException(string message) : Exception(message);

/// <summary>
/// Login Microsoft pelo fluxo de código de dispositivo, seguido da troca
/// Microsoft → Xbox Live → XSTS → Minecraft. Exige um Client ID de um app registrado no Azure.
/// </summary>
public sealed class MicrosoftAuth(string clientId, HttpClient? http = null)
{
    private const string Authority = "https://login.microsoftonline.com/consumers/oauth2/v2.0";
    private const string Scope = "XboxLive.signin offline_access";

    private readonly HttpClient _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };

    public async Task<DeviceCodeInfo> StartDeviceCodeAsync(CancellationToken ct)
    {
        EnsureClientId();
        using var response = await _http.PostAsync($"{Authority}/devicecode", Form(
            ("client_id", clientId),
            ("scope", Scope)), ct).ConfigureAwait(false);
        var json = await ReadJsonAsync(response, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new AuthException(Describe(json, "Não foi possível iniciar o login."));

        return new DeviceCodeInfo(
            json.GetProperty("user_code").GetString()!,
            json.GetProperty("verification_uri").GetString()!,
            json.TryGetProperty("message", out var m) ? m.GetString() ?? "" : "",
            json.GetProperty("device_code").GetString()!,
            json.TryGetProperty("interval", out var i) ? i.GetInt32() : 5,
            DateTimeOffset.UtcNow.AddSeconds(json.GetProperty("expires_in").GetInt32()));
    }

    /// <summary>Espera o usuário confirmar o código no navegador e conclui o login.</summary>
    public async Task<MinecraftSession> CompleteDeviceCodeAsync(DeviceCodeInfo info, CancellationToken ct)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(info.Interval, 1));
        while (DateTimeOffset.UtcNow < info.ExpiresAt)
        {
            await Task.Delay(interval, ct).ConfigureAwait(false);
            using var response = await _http.PostAsync($"{Authority}/token", Form(
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("client_id", clientId),
                ("device_code", info.DeviceCode)), ct).ConfigureAwait(false);
            var json = await ReadJsonAsync(response, ct).ConfigureAwait(false);

            if (response.IsSuccessStatusCode)
                return await ExchangeAsync(json, ct).ConfigureAwait(false);

            var error = json.TryGetProperty("error", out var e) ? e.GetString() : null;
            switch (error)
            {
                case "authorization_pending":
                    continue;
                case "slow_down":
                    interval += TimeSpan.FromSeconds(5);
                    continue;
                case "authorization_declined":
                    throw new AuthException("O login foi recusado.");
                case "expired_token":
                    throw new AuthException("O código expirou. Tente de novo.");
                default:
                    throw new AuthException(Describe(json, "Falha no login."));
            }
        }
        throw new AuthException("O código expirou. Tente de novo.");
    }

    /// <summary>Renova a sessão sem pedir login de novo, usando o refresh token guardado.</summary>
    public async Task<MinecraftSession> RefreshAsync(string refreshToken, CancellationToken ct)
    {
        EnsureClientId();
        using var response = await _http.PostAsync($"{Authority}/token", Form(
            ("grant_type", "refresh_token"),
            ("client_id", clientId),
            ("refresh_token", refreshToken),
            ("scope", Scope)), ct).ConfigureAwait(false);
        var json = await ReadJsonAsync(response, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new AuthException(Describe(json, "Não foi possível renovar o login."));
        return await ExchangeAsync(json, ct).ConfigureAwait(false);
    }

    private async Task<MinecraftSession> ExchangeAsync(JsonElement msToken, CancellationToken ct)
    {
        var msAccess = msToken.GetProperty("access_token").GetString()!;
        var refresh = msToken.TryGetProperty("refresh_token", out var r) ? r.GetString() : null;

        // 1. Xbox Live
        var xbl = await PostJsonAsync("https://user.auth.xboxlive.com/user/authenticate", new
        {
            Properties = new { AuthMethod = "RPS", SiteName = "user.auth.xboxlive.com", RpsTicket = "d=" + msAccess },
            RelyingParty = "http://auth.xboxlive.com",
            TokenType = "JWT",
        }, "Xbox Live", ct).ConfigureAwait(false);
        var xblToken = xbl.GetProperty("Token").GetString()!;

        // 2. XSTS para o Minecraft
        var xsts = await PostJsonAsync("https://xsts.auth.xboxlive.com/xsts/authorize", new
        {
            Properties = new { SandboxId = "RETAIL", UserTokens = new[] { xblToken } },
            RelyingParty = "rp://api.minecraftservices.com/",
            TokenType = "JWT",
        }, "XSTS", ct).ConfigureAwait(false);
        var xstsToken = xsts.GetProperty("Token").GetString()!;
        var uhs = xsts.GetProperty("DisplayClaims").GetProperty("xui")[0].GetProperty("uhs").GetString()!;

        // 3. Minecraft
        var mc = await PostJsonAsync("https://api.minecraftservices.com/authentication/login_with_xbox", new
        {
            identityToken = $"XBL3.0 x={uhs};{xstsToken}",
        }, "Minecraft", ct).ConfigureAwait(false);

        var token = mc.GetProperty("access_token").GetString()!;
        var expires = mc.TryGetProperty("expires_in", out var ex) ? ex.GetInt32() : 86400;
        return new MinecraftSession(token, DateTimeOffset.UtcNow.AddSeconds(expires - 60), refresh);
    }

    private async Task<JsonElement> PostJsonAsync(string url, object body, string step, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var json = await ReadJsonAsync(response, ct).ConfigureAwait(false);
        if (response.IsSuccessStatusCode) return json;

        if (step == "XSTS" && json.ValueKind == JsonValueKind.Object && json.TryGetProperty("XErr", out var xerr))
        {
            throw new AuthException(xerr.GetInt64() switch
            {
                2148916233 => "Esta conta Microsoft não tem perfil Xbox. Crie um em xbox.com e tente de novo.",
                2148916238 => "Contas de menores precisam ser adicionadas a uma família pelo responsável.",
                _ => $"O Xbox Live recusou o login (código {xerr.GetInt64()}).",
            });
        }
        if (step == "Minecraft" && (int)response.StatusCode == 403)
            throw new AuthException("O Minecraft recusou este Client ID. Apps novos do Azure precisam de aprovação da Mojang; use a opção de colar o token.");

        throw new AuthException($"Falha na etapa {step} (HTTP {(int)response.StatusCode}).");
    }

    private void EnsureClientId()
    {
        if (string.IsNullOrWhiteSpace(clientId))
            throw new AuthException("Informe o Client ID do app do Azure nas Configurações.");
    }

    private static FormUrlEncodedContent Form(params (string Key, string Value)[] pairs) =>
        new(pairs.Select(p => new KeyValuePair<string, string>(p.Key, p.Value)));

    private static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(text)) return default;
        try
        {
            return JsonDocument.Parse(text).RootElement.Clone();
        }
        catch (JsonException)
        {
            return default;
        }
    }

    private static string Describe(JsonElement json, string fallback) =>
        json.ValueKind == JsonValueKind.Object && json.TryGetProperty("error_description", out var d)
            ? $"{fallback} {d.GetString()?.Split('\r', '\n')[0]}"
            : fallback;
}
