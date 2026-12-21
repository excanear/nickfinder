using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NickFinder.App.Services;
using NickFinder.Core.Auth;

namespace NickFinder.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly AppServices _services;
    private readonly Action<string> _toast;
    private readonly Action _dataCleared;
    private CancellationTokenSource? _loginCts;
    private bool _loading = true;

    public SettingsViewModel(AppServices services, Action<string> toast, Action dataCleared)
    {
        _services = services;
        _toast = toast;
        _dataCleared = dataCleared;
        var s = services.Settings;
        RequestsPerMinute = s.RequestsPerMinute;
        AuthRequestsPerMinute = s.AuthRequestsPerMinute;
        CacheHours = s.CacheHours;
        VerifyWithAccount = s.VerifyWithAccount;
        NotifyOnComplete = s.NotifyOnComplete;
        AzureClientId = s.AzureClientId;
        PerSiteRequestsPerMinute = s.PerSiteRequestsPerMinute;
        MaxParallelChecks = s.MaxParallelChecks;
        IncludeNsfwSites = s.IncludeNsfwSites;
        KeepEvidence = s.KeepEvidence;
        HasHibpKey = s.HibpApiKey is not null;
        RefreshCatalogText();
        _loading = false;
    }

    public AccountService Account => _services.Account;
    public string DataFolder => AppSettings.DataFolder;

    [ObservableProperty] private double _requestsPerMinute;
    [ObservableProperty] private double _authRequestsPerMinute;
    [ObservableProperty] private int _cacheHours;
    [ObservableProperty] private bool _verifyWithAccount;
    [ObservableProperty] private bool _notifyOnComplete;
    [ObservableProperty] private string _azureClientId = "";
    [ObservableProperty] private double _perSiteRequestsPerMinute;
    [ObservableProperty] private int _maxParallelChecks;
    [ObservableProperty] private bool _includeNsfwSites;
    [ObservableProperty] private bool _keepEvidence;
    [ObservableProperty] private string _catalogText = "";
    [ObservableProperty] private string _hibpKeyInput = "";
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(HibpKeyText))] private bool _hasHibpKey;

    public string HibpKeyText => HasHibpKey
        ? "Chave salva, cifrada para este usuário do Windows. Os pivôs de e-mail consultam vazamentos."
        : "Opcional. Com a chave, os pivôs de e-mail mostram em quais vazamentos o endereço aparece.";

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void SaveHibpKey()
    {
        if (string.IsNullOrWhiteSpace(HibpKeyInput)) return;
        _services.Settings.HibpApiKey = HibpKeyInput;
        _services.Settings.Save();
        HibpKeyInput = "";
        HasHibpKey = true;
        _toast("Chave salva");
    }

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void RemoveHibpKey()
    {
        _services.Settings.HibpApiKey = null;
        _services.Settings.Save();
        HasHibpKey = false;
        _toast("Chave removida");
    }

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void OpenHibpSite() =>
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://haveibeenpwned.com/API/Key") { UseShellExecute = true });
    [ObservableProperty] private bool _isUpdatingCatalog;

    public string RateHint => $"Cada consulta verifica 10 nomes, então {RequestsPerMinute:0} por minuto são até {RequestsPerMinute * 10:0} nomes por minuto. " +
                              "A Mojang aceita cerca de 60 por minuto por IP. Acima disso as consultas são recusadas e o app espera antes de continuar.";

    partial void OnRequestsPerMinuteChanged(double value)
    {
        OnPropertyChanged(nameof(RateHint));
        Save();
    }

    partial void OnAuthRequestsPerMinuteChanged(double value) => Save();
    partial void OnCacheHoursChanged(int value) => Save();
    partial void OnVerifyWithAccountChanged(bool value) => Save();
    partial void OnNotifyOnCompleteChanged(bool value) => Save();
    partial void OnAzureClientIdChanged(string value) => Save();
    partial void OnPerSiteRequestsPerMinuteChanged(double value) => Save();
    partial void OnMaxParallelChecksChanged(int value) => Save();
    partial void OnIncludeNsfwSitesChanged(bool value) => Save();
    partial void OnKeepEvidenceChanged(bool value) => Save();

    private void Save()
    {
        if (_loading) return;
        var s = _services.Settings;
        s.RequestsPerMinute = Math.Round(Math.Clamp(RequestsPerMinute, 1, 600));
        s.AuthRequestsPerMinute = Math.Round(Math.Clamp(AuthRequestsPerMinute, 1, 600));
        s.CacheHours = Math.Clamp(CacheHours, 0, 24 * 365);
        s.VerifyWithAccount = VerifyWithAccount;
        s.NotifyOnComplete = NotifyOnComplete;
        s.AzureClientId = AzureClientId.Trim();
        s.PerSiteRequestsPerMinute = Math.Round(Math.Clamp(PerSiteRequestsPerMinute, 1, 600));
        s.MaxParallelChecks = Math.Clamp(MaxParallelChecks, 1, 64);
        s.IncludeNsfwSites = IncludeNsfwSites;
        s.KeepEvidence = KeepEvidence;
        s.Save();
        _services.ApplyRateLimits();
    }

    // ---------- Conta ----------

    [ObservableProperty] private bool _isWaitingForCode;
    [ObservableProperty] private string _userCode = "";
    [ObservableProperty] private string _verificationUri = "";
    [ObservableProperty] private string _manualToken = "";
    [ObservableProperty] private string? _accountError;

    [RelayCommand]
    private async Task SignInMicrosoft()
    {
        AccountError = null;
        _loginCts?.Cancel();
        _loginCts = new CancellationTokenSource();
        var ct = _loginCts.Token;
        try
        {
            Account.IsBusy = true;
            var info = await Account.StartDeviceLoginAsync(ct);
            UserCode = info.UserCode;
            VerificationUri = info.VerificationUri;
            IsWaitingForCode = true;
            TryCopy(info.UserCode);
            OpenUrl(info.VerificationUri);
            await Account.CompleteDeviceLoginAsync(info, ct);
            _toast($"Conectado como {Account.DisplayName}");
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is AuthException or HttpRequestException)
        {
            AccountError = ex.Message;
        }
        finally
        {
            IsWaitingForCode = false;
            Account.IsBusy = false;
        }
    }

    [RelayCommand]
    private void CancelSignIn() => _loginCts?.Cancel();

    [RelayCommand]
    private void CopyCode() => TryCopy(UserCode);

    [RelayCommand]
    private void OpenVerification() => OpenUrl(VerificationUri);

    [RelayCommand]
    private async Task SignInWithToken()
    {
        AccountError = null;
        try
        {
            Account.IsBusy = true;
            await Account.SignInWithTokenAsync(ManualToken);
            ManualToken = "";
            _toast($"Conectado como {Account.DisplayName}");
        }
        catch (Exception ex) when (ex is AuthException or HttpRequestException)
        {
            AccountError = ex.Message;
        }
        finally
        {
            Account.IsBusy = false;
        }
    }

    [RelayCommand]
    private void SignOut()
    {
        Account.SignOut();
        _toast("Conta desconectada");
    }

    [RelayCommand]
    private void OpenAzureGuide() => OpenUrl("https://learn.microsoft.com/entra/identity-platform/quickstart-register-app");

    // ---------- Catálogo de sites ----------

    private void RefreshCatalogText()
    {
        var c = _services.Catalog;
        var origin = c.UpdatedAt is { } at ? $"atualizado em {at.ToLocalTime():dd/MM/yyyy}" : "versão que vem com o app";
        CatalogText = $"{Format.Number(c.Sites.Count)} sites, {origin}. Regras do projeto WhatsMyName (CC BY-SA 4.0).";
    }

    [RelayCommand]
    private async Task UpdateCatalog()
    {
        if (IsUpdatingCatalog) return;
        IsUpdatingCatalog = true;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var catalog = await _services.UpdateCatalogAsync(cts.Token);
            RefreshCatalogText();
            _toast($"Catálogo atualizado: {Format.Number(catalog.Sites.Count)} sites");
        }
        catch (Exception ex)
        {
            _toast($"Não foi possível atualizar o catálogo: {ex.Message.Split('\n')[0]}");
        }
        finally
        {
            IsUpdatingCatalog = false;
        }
    }

    // ---------- Dados ----------

    [RelayCommand]
    private void OpenDataFolder()
    {
        Directory.CreateDirectory(DataFolder);
        Process.Start(new ProcessStartInfo(DataFolder) { UseShellExecute = true });
    }

    [RelayCommand]
    private async Task ClearCache()
    {
        var box = new Wpf.Ui.Controls.MessageBox
        {
            Title = "Apagar o histórico?",
            Content = "Apaga todos os nicks verificados e o progresso das varreduras. Os favoritos são mantidos.",
            PrimaryButtonText = "Apagar",
            CloseButtonText = "Cancelar",
        };
        if (await box.ShowDialogAsync() != Wpf.Ui.Controls.MessageBoxResult.Primary) return;
        _dataCleared();
    }

    private void TryCopy(string text)
    {
        try
        {
            Clipboard.SetText(text);
            _toast("Código copiado");
        }
        catch (Exception)
        {
        }
    }

    private static void OpenUrl(string url)
    {
        if (!string.IsNullOrEmpty(url))
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }
}
