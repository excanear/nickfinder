using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NickFinder.Core.Osint;

/// <summary>Um site do catálogo, no formato do projeto WhatsMyName.</summary>
public sealed class SiteDefinition
{
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("uri_check")] public string UriCheck { get; set; } = "";
    [JsonPropertyName("uri_pretty")] public string? UriPretty { get; set; }
    [JsonPropertyName("post_body")] public string? PostBody { get; set; }
    [JsonPropertyName("headers")] public Dictionary<string, string>? Headers { get; set; }
    [JsonPropertyName("e_code")] public int ExistsCode { get; set; }
    [JsonPropertyName("e_string")] public string ExistsString { get; set; } = "";
    [JsonPropertyName("m_code")] public int MissingCode { get; set; }
    [JsonPropertyName("m_string")] public string MissingString { get; set; } = "";
    [JsonPropertyName("strip_bad_char")] public string? StripBadChar { get; set; }
    [JsonPropertyName("cat")] public string Category { get; set; } = "misc";
    [JsonPropertyName("protection")] public List<string>? Protection { get; set; }
    [JsonPropertyName("valid")] public bool? Valid { get; set; }
    [JsonPropertyName("known")] public List<string>? Known { get; set; }

    /// <summary>Site interno que não usa as regras do catálogo (ex.: Minecraft pela API da Mojang).</summary>
    [JsonIgnore] public bool BuiltIn { get; init; }

    public bool IsNsfw => Category.Contains("NSFW", StringComparison.OrdinalIgnoreCase);
    public bool IsProtected => Protection is { Count: > 0 };

    public string AccountFor(string username)
    {
        var account = username;
        if (!string.IsNullOrEmpty(StripBadChar))
            foreach (var c in StripBadChar) account = account.Replace(c.ToString(), "");
        return account;
    }

    public string CheckUrl(string username) => UriCheck.Replace("{account}", Uri.EscapeDataString(AccountFor(username)));
    public string ProfileUrl(string username) => (UriPretty ?? UriCheck).Replace("{account}", Uri.EscapeDataString(AccountFor(username)));
}

public sealed class SiteCatalog
{
    public const string MinecraftSiteName = "Minecraft";

    private SiteCatalog(List<SiteDefinition> sites, string source, DateTimeOffset? updatedAt)
    {
        Sites = sites;
        Source = source;
        UpdatedAt = updatedAt;
    }

    public IReadOnlyList<SiteDefinition> Sites { get; }
    public string Source { get; }
    public DateTimeOffset? UpdatedAt { get; }

    public IReadOnlyList<string> Categories =>
        Sites.Select(s => s.Category).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c).ToList();

    public const string UpdateUrl = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json";

    /// <summary>
    /// Carrega o catálogo baixado pelo usuário (se existir) ou a cópia que vem com o app,
    /// e acrescenta o Minecraft, verificado pela API oficial da Mojang.
    /// </summary>
    public static SiteCatalog Load(string? userCatalogPath)
    {
        if (!string.IsNullOrEmpty(userCatalogPath) && File.Exists(userCatalogPath))
        {
            try
            {
                return Parse(File.ReadAllText(userCatalogPath), "atualizado", File.GetLastWriteTimeUtc(userCatalogPath));
            }
            catch (Exception)
            {
                // Arquivo baixado corrompido: volta para a cópia embutida.
            }
        }

        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("NickFinder.Core.wmn-data.json")
                           ?? throw new InvalidOperationException("Catálogo embutido não encontrado.");
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd(), "embutido", null);
    }

    public static SiteCatalog Parse(string json, string source, DateTimeOffset? updatedAt)
    {
        var doc = JsonSerializer.Deserialize<CatalogFile>(json) ?? throw new FormatException("Catálogo vazio.");
        var sites = (doc.Sites ?? [])
            .Where(s => s.Valid != false
                        && !string.IsNullOrWhiteSpace(s.Name)
                        && (s.UriCheck.Contains("{account}") || s.PostBody?.Contains("{account}") == true))
            .ToList();
        if (sites.Count < 50) throw new FormatException("O catálogo parece incompleto.");

        sites.Insert(0, new SiteDefinition
        {
            Name = MinecraftSiteName,
            UriCheck = "https://api.minecraftservices.com/minecraft/profile/lookup/bulk/byname",
            UriPretty = "https://namemc.com/profile/{account}",
            Category = "gaming",
            BuiltIn = true,
        });
        return new SiteCatalog(sites, source, updatedAt);
    }

    /// <summary>Baixa a versão mais recente do catálogo e valida antes de salvar.</summary>
    public static async Task<SiteCatalog> DownloadAsync(HttpClient http, string savePath, CancellationToken ct)
    {
        var json = await http.GetStringAsync(UpdateUrl, ct).ConfigureAwait(false);
        var catalog = Parse(json, "atualizado", DateTimeOffset.UtcNow);
        Directory.CreateDirectory(Path.GetDirectoryName(savePath)!);
        await File.WriteAllTextAsync(savePath, json, ct).ConfigureAwait(false);
        return catalog;
    }

    private sealed class CatalogFile
    {
        [JsonPropertyName("sites")] public List<SiteDefinition>? Sites { get; set; }
    }
}
