using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using NickFinder.Core.Mojang;
using NickFinder.Core.Osint;

namespace NickFinder.Core.Tests;

public class OsintTests
{
    private static SiteDefinition Site(string name = "Exemplo") => new()
    {
        Name = name,
        UriCheck = "https://example.test/u/{account}",
        ExistsCode = 200,
        ExistsString = "profile-card",
        MissingCode = 404,
        MissingString = "Not found",
        Category = "social",
    };

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(respond(request));
    }

    [Fact]
    public void Embedded_catalog_loads_with_minecraft_first()
    {
        var catalog = SiteCatalog.Load(null);
        Assert.True(catalog.Sites.Count > 500);
        Assert.Equal(SiteCatalog.MinecraftSiteName, catalog.Sites[0].Name);
        Assert.True(catalog.Sites[0].BuiltIn);
        Assert.Contains("social", catalog.Categories);
    }

    [Theory]
    [InlineData(200, "<div class=\"profile-card\">", FindingStatus.Found)]
    [InlineData(404, "Not found", FindingStatus.NotFound)]
    [InlineData(404, "outra página", FindingStatus.NotFound)]
    [InlineData(200, "Just a moment... (cloudflare)", FindingStatus.Inconclusive)]
    [InlineData(503, "", FindingStatus.Inconclusive)]
    public void Classify_follows_catalog_rules(int code, string body, FindingStatus expected)
    {
        Assert.Equal(expected, SiteChecker.Classify(Site(), code, body));
    }

    [Fact]
    public void Strip_bad_char_and_url_building()
    {
        var site = new SiteDefinition { Name = "Blog", UriCheck = "https://{account}.blogspot.com/", UriPretty = null, StripBadChar = "." };
        Assert.Equal("https://joaosilva.blogspot.com/", site.CheckUrl("joao.silva"));
    }

    [Fact]
    public void Variants_cover_separators_leet_and_suffixes()
    {
        var v = VariantGenerator.Generate(["joao.silva"], new VariantOptions { Separators = true, Leet = true, Suffixes = "1,99" });
        Assert.Equal("joao.silva", v[0]);
        Assert.Contains("joaosilva", v);
        Assert.Contains("joao_silva", v);
        Assert.Contains("joao-silva", v);
        Assert.Contains("j040.51lv4", v);
        Assert.Contains("joaosilva99", v);
        Assert.Equal(v.Count, v.Distinct(StringComparer.OrdinalIgnoreCase).Count());

        var camel = VariantGenerator.Generate(["JoaoSilva"], new VariantOptions());
        Assert.Contains("joao_silva", camel);
    }

    [Fact]
    public async Task Checker_hashes_response_and_classifies()
    {
        var http = new HttpClient(new FakeHandler(r => new HttpResponseMessage(
            r.RequestUri!.AbsolutePath.EndsWith("/alice") ? HttpStatusCode.OK : HttpStatusCode.NotFound)
        {
            Content = new StringContent(r.RequestUri!.AbsolutePath.EndsWith("/alice") ? "<div class=\"profile-card\">" : "Not found", Encoding.UTF8),
        }));
        var checker = new SiteChecker(new MojangClient(), http) { PerHostRequestsPerMinute = 6000 };

        var hit = await checker.CheckAsync(Site(), "alice", CancellationToken.None);
        var miss = await checker.CheckAsync(Site(), "bob", CancellationToken.None);

        Assert.Equal(FindingStatus.Found, hit.Status);
        Assert.Equal(64, hit.Sha256!.Length);
        Assert.Equal(FindingStatus.NotFound, miss.Status);
    }

    [Fact]
    public void Audit_chain_detects_tampering()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"nf-osint-{Guid.NewGuid():N}");
        var db = Path.Combine(dir, "osint.db");
        var store = new CaseStore(db, Path.Combine(dir, "evidencias"));

        Assert.Throws<ArgumentException>(() => store.CreateCase("Caso", "alvo", "escopo", ""));
        var c = store.CreateCase("Caso 1", "alice", "redes sociais", "Contrato 123, assinado pelo cliente");

        var result = new SiteCheckResult(Site(), "alice", FindingStatus.Found, 200, "https://example.test/u/alice", "https://example.test/u/alice",
            "ab", Encoding.UTF8.GetBytes("<div class=\"profile-card\">"), DateTimeOffset.UtcNow, null);
        var finding = store.SaveFinding(c.Id, result, keepEvidence: true);
        Assert.True(File.Exists(finding.EvidencePath));
        store.Audit(c.Id, "conta_encontrada", "Exemplo; alice");

        Assert.True(store.VerifyChain(c.Id).Valid);
        Assert.Equal(2, store.VerifyChain(c.Id).Entries);

        using (var conn = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE audit SET details = 'adulterado' WHERE action = 'conta_encontrada'";
            cmd.ExecuteNonQuery();
        }
        var check = store.VerifyChain(c.Id);
        Assert.False(check.Valid);
        Assert.NotNull(check.BrokenAtId);
    }
}
