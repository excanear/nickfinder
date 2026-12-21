using System.IO;
using System.Text.Json;
using NickFinder.Core.Scanning;

namespace NickFinder.App.Services;

/// <summary>Configurações do usuário, salvas em %LOCALAPPDATA%\NickFinder\settings.json.</summary>
public sealed class AppSettings : ICheckSettings
{
    public double RequestsPerMinute { get; set; } = 60;
    public double AuthRequestsPerMinute { get; set; } = 20;
    public int CacheHours { get; set; } = 24;
    public bool VerifyWithAccount { get; set; } = true;
    public bool NotifyOnComplete { get; set; } = true;
    public string AzureClientId { get; set; } = "";

    // Investigações (OSINT)
    public double PerSiteRequestsPerMinute { get; set; } = 30;
    public int MaxParallelChecks { get; set; } = 12;
    public bool IncludeNsfwSites { get; set; }
    public bool KeepEvidence { get; set; } = true;

    /// <summary>Chave da API do Have I Been Pwned, cifrada com DPAPI (só abre neste usuário do Windows).</summary>
    public string? HibpApiKeyProtected { get; set; }

    [System.Text.Json.Serialization.JsonIgnore]
    public string? HibpApiKey
    {
        get
        {
            if (string.IsNullOrEmpty(HibpApiKeyProtected)) return null;
            try
            {
                var bytes = System.Security.Cryptography.ProtectedData.Unprotect(Convert.FromBase64String(HibpApiKeyProtected), null,
                    System.Security.Cryptography.DataProtectionScope.CurrentUser);
                return System.Text.Encoding.UTF8.GetString(bytes);
            }
            catch (Exception)
            {
                return null;
            }
        }
        set => HibpApiKeyProtected = string.IsNullOrWhiteSpace(value)
            ? null
            : Convert.ToBase64String(System.Security.Cryptography.ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes(value.Trim()), null,
                System.Security.Cryptography.DataProtectionScope.CurrentUser));
    }

    /// <summary>Pasta de dados. NICKFINDER_DATA permite usar outra pasta (testes, modo portátil).</summary>
    public static string DataFolder { get; } =
        Environment.GetEnvironmentVariable("NICKFINDER_DATA") is { Length: > 0 } custom
            ? Path.GetFullPath(custom)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NickFinder");

    private static string FilePath => Path.Combine(DataFolder, "settings.json");

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new AppSettings();
        }
        catch (Exception)
        {
            // Arquivo corrompido: volta ao padrão.
        }
        return new AppSettings();
    }

    public void Save()
    {
        Directory.CreateDirectory(DataFolder);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
    }
}
