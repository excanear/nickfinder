using System.IO;
using System.Net.Http;
using NickFinder.Core.Mojang;
using NickFinder.Core.Osint;
using NickFinder.Core.Scanning;
using NickFinder.Core.Storage;

namespace NickFinder.App.Services;

/// <summary>Objetos compartilhados pelo app inteiro.</summary>
public sealed class AppServices
{
    public static AppServices Current { get; private set; } = null!;

    public AppSettings Settings { get; }
    public NickDatabase Database { get; }
    public MojangClient Client { get; }
    public AccountService Account { get; }

    // Investigações (OSINT)
    public CaseStore Cases { get; }
    public SiteChecker SiteChecker { get; }
    public SiteCatalog Catalog { get; private set; }
    public static string CatalogPath => Path.Combine(AppSettings.DataFolder, "catalogo", "wmn-data.json");
    public static string EvidenceFolder => Path.Combine(AppSettings.DataFolder, "evidencias");

    private AppServices()
    {
        Settings = AppSettings.Load();
        Database = new NickDatabase(Path.Combine(AppSettings.DataFolder, "nickfinder.db"));
        Client = new MojangClient();
        ApplyRateLimits();
        Account = new AccountService(Client, Settings);

        Cases = new CaseStore(Path.Combine(AppSettings.DataFolder, "investigacoes.db"), EvidenceFolder);
        SiteChecker = new SiteChecker(Client);
        Catalog = SiteCatalog.Load(CatalogPath);
        ApplyRateLimits();
    }

    /// <summary>Baixa o catálogo mais recente de sites e passa a usá-lo.</summary>
    public async Task<SiteCatalog> UpdateCatalogAsync(CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        Catalog = await SiteCatalog.DownloadAsync(http, CatalogPath, ct);
        return Catalog;
    }

    public IImageHasher ImageHasher { get; } = new WpfImageHasher();

    public ProfileAnalyzer CreateAnalyzer() => new(Cases, SiteChecker, ImageHasher);

    public InvestigationRunner CreateInvestigationRunner() =>
        new(Cases, SiteChecker, CreateAnalyzer()) { MaxParallel = Math.Clamp(Settings.MaxParallelChecks, 1, 64) };

    public PivotService CreatePivotService() => new(Cases, SiteChecker, Catalog) { HibpApiKey = Settings.HibpApiKey };

    public static AppServices Create() => Current = new AppServices();

    public void ApplyRateLimits()
    {
        Client.PublicLimiter.RequestsPerMinute = Settings.RequestsPerMinute;
        Client.AuthLimiter.RequestsPerMinute = Settings.AuthRequestsPerMinute;
        if (SiteChecker is not null) SiteChecker.PerHostRequestsPerMinute = Math.Clamp(Settings.PerSiteRequestsPerMinute, 1, 600);
    }

    /// <summary>Cada módulo tem seu próprio verificador, para as mensagens saírem com o módulo certo.</summary>
    public ScanRunner CreateRunner(int length) =>
        new(length, Database, new NameChecker(Client, Settings), Client, Settings);

    public NameChecker CreateChecker() => new(Client, Settings);
}
