using System.Text;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using NickFinder.Core.Auth;
using NickFinder.Core.Mojang;

namespace NickFinder.App.Services;

/// <summary>Estado da conta Microsoft/Minecraft usada na checagem exata.</summary>
public sealed partial class AccountService(MojangClient client, AppSettings settings) : ObservableObject
{
    [ObservableProperty] private bool _isSignedIn;
    [ObservableProperty] private string _displayName = "Não conectada";
    [ObservableProperty] private string _detail = "Checagem pública (sem login)";
    [ObservableProperty] private bool _isBusy;

    private StoredSession? _session;

    public async Task InitializeAsync()
    {
        _session = SessionStore.Load();
        if (_session is null) return;

        if (_session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            if (_session.Manual || string.IsNullOrEmpty(_session.RefreshToken) || string.IsNullOrWhiteSpace(settings.AzureClientId))
            {
                Expire("A sessão expirou. Entre novamente.");
                return;
            }
            try
            {
                var renewed = await new MicrosoftAuth(settings.AzureClientId).RefreshAsync(_session.RefreshToken, CancellationToken.None);
                await ApplyAsync(renewed.AccessToken, renewed.ExpiresAt, renewed.MicrosoftRefreshToken ?? _session.RefreshToken, manual: false);
            }
            catch (Exception)
            {
                Expire("Não foi possível renovar a sessão. Entre novamente.");
            }
            return;
        }

        client.AccessToken = _session.AccessToken;
        SetSignedIn(_session);
    }

    public Task<DeviceCodeInfo> StartDeviceLoginAsync(CancellationToken ct) =>
        new MicrosoftAuth(settings.AzureClientId).StartDeviceCodeAsync(ct);

    public async Task CompleteDeviceLoginAsync(DeviceCodeInfo info, CancellationToken ct)
    {
        var session = await new MicrosoftAuth(settings.AzureClientId).CompleteDeviceCodeAsync(info, ct);
        await ApplyAsync(session.AccessToken, session.ExpiresAt, session.MicrosoftRefreshToken, manual: false);
    }

    /// <summary>Entra colando um token Bearer do Minecraft (válido por cerca de 24 h).</summary>
    public async Task SignInWithTokenAsync(string token)
    {
        token = token.Trim();
        if (token.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) token = token[7..].Trim();
        if (token.Length < 20) throw new AuthException("Esse token não parece válido.");
        var expires = ReadJwtExpiry(token) ?? DateTimeOffset.UtcNow.AddHours(24);
        if (expires <= DateTimeOffset.UtcNow) throw new AuthException("Esse token já expirou.");
        await ApplyAsync(token, expires, null, manual: true);
    }

    public void SignOut()
    {
        SessionStore.Clear();
        _session = null;
        client.AccessToken = null;
        IsSignedIn = false;
        DisplayName = "Não conectada";
        Detail = "Checagem pública (sem login)";
    }

    /// <summary>Chamado quando a API recusa o token no meio de uma varredura.</summary>
    public void Expire(string message)
    {
        SessionStore.Clear();
        _session = null;
        client.AccessToken = null;
        IsSignedIn = false;
        DisplayName = "Não conectada";
        Detail = message;
    }

    private async Task ApplyAsync(string token, DateTimeOffset expires, string? refresh, bool manual)
    {
        var previous = client.AccessToken;
        client.AccessToken = token;
        string? profile;
        try
        {
            profile = await client.GetOwnProfileNameAsync(CancellationToken.None);
        }
        catch (AuthExpiredException)
        {
            client.AccessToken = previous;
            throw new AuthException("O Minecraft recusou esse token.");
        }

        _session = new StoredSession(token, expires, refresh, profile, manual);
        SessionStore.Save(_session);
        SetSignedIn(_session);
    }

    private void SetSignedIn(StoredSession s)
    {
        IsSignedIn = true;
        DisplayName = s.ProfileName ?? "Conta Microsoft";
        Detail = s.Manual
            ? $"Token válido até {s.ExpiresAt.ToLocalTime():dd/MM HH:mm}"
            : "Checagem exata ativa";
    }

    private static DateTimeOffset? ReadJwtExpiry(string token)
    {
        try
        {
            var parts = token.Split('.');
            if (parts.Length < 2) return null;
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            return doc.RootElement.TryGetProperty("exp", out var exp) ? DateTimeOffset.FromUnixTimeSeconds(exp.GetInt64()) : null;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
