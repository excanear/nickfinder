using System.Net;
using System.Text;
using NickFinder.Core.Mojang;
using NickFinder.Core.Osint;

namespace NickFinder.Core.Tests;

public class PivotTests
{
    [Theory]
    [InlineData("Ana@Exemplo.com.br", PivotKind.Email, "ana@exemplo.com.br")]
    [InlineData("mailto:ana@exemplo.com.br", PivotKind.Email, "ana@exemplo.com.br")]
    [InlineData("https://www.Exemplo.com.br/contato", PivotKind.Domain, "exemplo.com.br")]
    [InlineData("exemplo.dev", PivotKind.Domain, "exemplo.dev")]
    [InlineData("@ana_souza", PivotKind.Username, "ana_souza")]
    public void Classifies_input(string input, PivotKind kind, string value)
    {
        var parsed = PivotText.Classify(input);
        Assert.NotNull(parsed);
        Assert.Equal(kind, parsed.Value.Kind);
        Assert.Equal(value, parsed.Value.Value);
    }

    [Fact]
    public void Rejects_garbage()
    {
        Assert.Null(PivotText.Classify("dois nomes"));
        Assert.Null(PivotText.Classify("a@b"));
        Assert.Null(PivotText.Classify(""));
    }

    [Fact]
    public void Email_security_flags_spoofable_and_protected_domains()
    {
        var none = EmailSecurity.Assess([], [], hasMx: true);
        Assert.Equal(Tone.Bad, none.Lines[0].Tone);
        Assert.Contains(none.Lines, l => l.Label == "SPF" && l.Tone == Tone.Bad);
        Assert.Contains(none.Lines, l => l.Label == "DMARC" && l.Tone == Tone.Bad);

        var monitor = EmailSecurity.Assess(["v=spf1 include:_spf.google.com ~all"], ["v=DMARC1; p=none; rua=mailto:x@y.com"], hasMx: true);
        Assert.Equal(Tone.Bad, monitor.Lines[0].Tone);
        Assert.Contains(monitor.Lines, l => l.Label == "SPF" && l.Tone == Tone.Warn);
        Assert.Contains(monitor.Lines, l => l.Label == "DMARC" && l.Tone == Tone.Warn);

        var strict = EmailSecurity.Assess(["v=spf1 -all"], ["v=DMARC1; p=reject; pct=50"], hasMx: false);
        Assert.Equal(Tone.Good, strict.Lines[0].Tone);
        Assert.Contains(strict.Lines, l => l.Label == "Cobertura" && l.Tone == Tone.Warn);
        Assert.NotNull(strict.Note);

        var twoSpf = EmailSecurity.Assess(["v=spf1 -all", "v=spf1 ~all"], [], hasMx: true);
        Assert.Contains(twoSpf.Lines, l => l.Label == "SPF" && l.Value.Contains("inválido"));
    }

    [Fact]
    public void Discovery_turns_links_and_emails_into_pivots()
    {
        var meta = new ProfileMetadata("Ana", null, null, null,
            ["https://twitter.com/ana_dev", "https://anasouza.example/blog", "https://github.com/anasouza", "https://www.linkedin.com/in/ana-souza-123", "https://linktr.ee/ana"])
        {
            Emails = ["ana@souzaconsultoria.example", "ana.souza.ficticia@gmail.com"],
        };
        var node = new ProfileNode(1, "GitLab", "anasouza", "https://gitlab.com/anasouza", meta, null, null);
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "gitlab.com" };
        var leads = PivotDiscovery.FromProfiles([node], hosts);

        Assert.Contains(leads, l => l.Kind == PivotKind.Username && l.Value == "ana_dev");
        Assert.Contains(leads, l => l.Kind == PivotKind.Username && l.Value == "ana-souza-123");
        Assert.DoesNotContain(leads, l => l.Kind == PivotKind.Username && l.Value == "anasouza");  // é o próprio username
        Assert.Contains(leads, l => l.Kind == PivotKind.Domain && l.Value == "anasouza.example");
        Assert.Contains(leads, l => l.Kind == PivotKind.Domain && l.Value == "souzaconsultoria.example");
        Assert.DoesNotContain(leads, l => l.Value is "gmail.com" or "linktr.ee" or "github.com");
        Assert.Equal(2, leads.Count(l => l.Kind == PivotKind.Email));
    }

    [Fact]
    public void Extractor_finds_public_emails_but_not_site_support()
    {
        var html = """
            <meta property="og:description" content="Pentester. Contato: ana@souzaconsultoria.example">
            <a href="mailto:support@gitlab.com">Suporte</a>
            <a href="mailto:ana.souza.ficticia@gmail.com?subject=oi">E-mail</a>
            <img src="logo@2x.png">
            """;
        var meta = MetadataExtractor.Extract(Encoding.UTF8.GetBytes(html), "https://gitlab.com/anasouza", "GitLab", "anasouza");
        Assert.Equal(["ana.souza.ficticia@gmail.com", "ana@souzaconsultoria.example"], meta.Emails.Order());
    }

    [Fact]
    public void Site_brand_links_and_organization_data_are_not_the_persons()
    {
        var html = """
            <script type="application/ld+json">{"@graph":[{"@type":"Organization","name":"JBZD","sameAs":["https://www.facebook.com/jebzdzidy/"]},
              {"@type":"Person","name":"Ana Souza","sameAs":["https://anasouza.example"]}]}</script>
            <a href="https://fosstodon.org/@chocolatey" rel="me" class="social">Chocolatey no Mastodon</a>
            <a href="https://twitter.com/anasouza_chocolatey" rel="me">meu twitter</a>
            <a href="https://ch0.co/podcast" rel="me" class="social" aria-label="Listen to the podcast">Podcast</a>
            <a href="mailto:projects-contact@chocolatey.io">Contato</a>
            """;
        var meta = MetadataExtractor.Extract(Encoding.UTF8.GetBytes(html), "https://community.chocolatey.org/profiles/anasouza", "Chocolatey", "anasouza");
        Assert.Contains("https://anasouza.example/", meta.Links);
        Assert.Contains("https://twitter.com/anasouza_chocolatey", meta.Links);  // tem o username: é da pessoa
        Assert.DoesNotContain(meta.Links, l => l.Contains("jebzdzidy") || l.Contains("fosstodon") || l.Contains("ch0.co"));
        Assert.Empty(meta.Emails);

        var leads = PivotDiscovery.FromLinks(["https://peertube.exemplo.be/video-channels/docs", "https://anasouza.example/"], "x", new HashSet<string>());
        Assert.Equal(["anasouza.example"], leads.Select(l => l.Value));
    }

    private sealed class FakeWeb(Func<HttpRequestMessage, (HttpStatusCode, string)> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            var (code, body) = respond(request);
            return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8) });
        }
    }

    private static string Doh(int type, params string[] data) =>
        "{\"Status\":0,\"Answer\":[" + string.Join(",", data.Select(d => $"{{\"name\":\"x\",\"type\":{type},\"TTL\":300,\"data\":{System.Text.Json.JsonSerializer.Serialize(d)}}}")) + "]}";

    [Fact]
    public async Task Domain_investigation_reads_dns_rdap_certificates_and_site()
    {
        var web = new FakeWeb(r =>
        {
            var url = r.RequestUri!.ToString();
            var q = System.Web.HttpUtility.ParseQueryString(r.RequestUri.Query);
            if (url.StartsWith(PivotInvestigator.DohUrl))
                return (HttpStatusCode.OK, (q["name"], q["type"]) switch
                {
                    ("acme.example", "A") => Doh(1, "203.0.113.7"),
                    ("acme.example", "MX") => Doh(15, "10 mx2.acme.example.", "1 mx1.acme.example."),
                    ("acme.example", "TXT") => Doh(16, "\"v=spf1 include:_spf.google.com ~all\"", "\"google-site-verification=abc\""),
                    ("_dmarc.acme.example", "TXT") => Doh(16, "\"v=DMARC1; p=none\""),
                    _ => "{\"Status\":0}",
                });
            if (url.StartsWith(PivotInvestigator.RdapUrl))
                return (HttpStatusCode.OK, """
                    {"events":[{"eventAction":"registration","eventDate":"2015-03-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2030-03-01T00:00:00Z"}],
                     "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Registrador Exemplo"]]]}],
                     "nameservers":[{"ldhName":"NS1.ACME.EXAMPLE"}],"status":["active"]}
                    """);
            if (url.StartsWith(PivotInvestigator.CrtUrl))
                return (HttpStatusCode.OK, """[{"name_value":"acme.example\nwww.acme.example"},{"name_value":"*.dev.acme.example"},{"name_value":"vpn.acme.example"},{"name_value":"evil.com""");  // cortado
            if (url == "https://acme.example/")
                return (HttpStatusCode.OK, """
                    <title>Acme</title><a href="https://twitter.com/acme_sec">X</a><a href="https://github.com/acme">GH</a>
                    <a href="mailto:contato@acme.example">contato@acme.example</a>
                    """);
            return (HttpStatusCode.NotFound, "");
        });
        var checker = new SiteChecker(new MojangClient(), new HttpClient(web)) { PerHostRequestsPerMinute = 6000 };
        var saved = new List<byte[]>();
        var investigator = new PivotInvestigator(checker, b => { saved.Add(b); return null; }, new HashSet<string>());

        var report = await investigator.InvestigateAsync(PivotKind.Domain, "acme.example", CancellationToken.None);

        var dns = report.Sections.First(s => s.Title == "DNS");
        Assert.Equal("1 mx1.acme.example\n10 mx2.acme.example", dns.Lines.First(l => l.Label == "MX").Value);
        Assert.Contains("Google Workspace", dns.Note);
        var mail = report.Sections.First(s => s.Title == "Segurança de e-mail");
        Assert.Equal(Tone.Bad, mail.Lines[0].Tone);
        var rdap = report.Sections.First(s => s.Title.StartsWith("Registro"));
        Assert.Contains(rdap.Lines, l => l.Label == "Registrador" && l.Value == "Registrador Exemplo");
        Assert.Contains(rdap.Lines, l => l.Label == "Nameservers" && l.Value == "ns1.acme.example");
        var certs = report.Sections.First(s => s.Title.StartsWith("Subdomínios"));
        Assert.Equal(["dev.acme.example", "vpn.acme.example", "www.acme.example"], certs.Lines.Select(l => l.Value));
        Assert.Equal(Tone.Warn, certs.Lines.First(l => l.Value == "vpn.acme.example").Tone);
        Assert.Contains(report.Leads, l => l.Kind == PivotKind.Username && l.Value == "acme_sec");
        Assert.Contains(report.Leads, l => l.Kind == PivotKind.Email && l.Value == "contato@acme.example");
        Assert.All(report.Sources.Where(s => s.Status == 200), s => Assert.NotNull(s.Sha256));
        Assert.Equal(report.Sources.Count(s => s.Sha256 is not null), saved.Count);
    }

    [Fact]
    public async Task Email_investigation_reads_gravatar_and_never_logs_hibp_key()
    {
        var web = new FakeWeb(r =>
        {
            var url = r.RequestUri!.ToString();
            if (url.StartsWith(PivotInvestigator.DohUrl)) return (HttpStatusCode.OK, Doh(15, "10 mx.souzaconsultoria.example."));
            if (url.StartsWith("https://gravatar.com/"))
                return (HttpStatusCode.OK, """
                    {"entry":[{"displayName":"Ana Souza","preferredUsername":"anasouza","profileUrl":"https://gravatar.com/anasouza",
                     "accounts":[{"url":"https://twitter.com/ana_dev"}],"urls":[{"value":"https://anasouza.example"}]}]}
                    """);
            if (url.StartsWith(PivotInvestigator.HibpUrl))
                return r.Headers.TryGetValues("hibp-api-key", out var k) && k.Single() == "SEGREDO"
                    ? (HttpStatusCode.OK, """[{"Name":"Exemplo","Title":"Exemplo","BreachDate":"2021-05-01","DataClasses":["Email addresses","Passwords"]}]""")
                    : (HttpStatusCode.Unauthorized, "");
            return (HttpStatusCode.NotFound, "");
        });
        var checker = new SiteChecker(new MojangClient(), new HttpClient(web)) { PerHostRequestsPerMinute = 6000 };
        var investigator = new PivotInvestigator(checker, null, new HashSet<string>()) { HibpApiKey = "SEGREDO" };

        var report = await investigator.InvestigateAsync(PivotKind.Email, "ana@souzaconsultoria.example", CancellationToken.None);

        var gravatar = report.Sections.First(s => s.Title == "Gravatar");
        Assert.Contains(gravatar.Lines, l => l.Label == "Nome" && l.Value == "Ana Souza");
        var breaches = report.Sections.First(s => s.Title.StartsWith("Vazamentos"));
        Assert.Equal(Tone.Bad, Assert.Single(breaches.Lines).Tone);
        Assert.Contains(report.Leads, l => l is { Kind: PivotKind.Domain, Value: "souzaconsultoria.example" });
        Assert.Contains(report.Leads, l => l is { Kind: PivotKind.Username, Value: "anasouza" });
        Assert.Contains(report.Leads, l => l is { Kind: PivotKind.Username, Value: "ana_dev" });
        Assert.Contains(report.Leads, l => l is { Kind: PivotKind.Domain, Value: "anasouza.example" });
        Assert.DoesNotContain(report.Sources, s => s.Url.Contains("SEGREDO") || s.Name.Contains("SEGREDO"));

        // Sem chave: a consulta de vazamentos não acontece.
        web.Requests.Clear();
        investigator.HibpApiKey = null;
        report = await investigator.InvestigateAsync(PivotKind.Email, "ana@souzaconsultoria.example", CancellationToken.None);
        Assert.DoesNotContain(web.Requests, r => r.RequestUri!.Host.Contains("haveibeenpwned"));
        Assert.NotNull(report.Sections.First(s => s.Title.StartsWith("Vazamentos")).Note);
    }

    [Fact]
    public void Pivots_are_stored_with_reports()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"nf-pivot-{Guid.NewGuid():N}");
        var store = new CaseStore(Path.Combine(dir, "osint.db"), Path.Combine(dir, "ev"));
        var c = store.CreateCase("Caso", "ana", "", "Teste");
        var p = store.AddPivot(c.Id, PivotKind.Domain, "acme.example", "manual");
        Assert.Equal(p.Id, store.AddPivot(c.Id, PivotKind.Domain, "acme.example", "outra").Id);  // sem duplicar
        store.SavePivotReport(p.Id, new PivotReport([new PivotSection("DNS", [new PivotLine("A", "1.2.3.4", Tone.Good)])], [], [], DateTimeOffset.UtcNow));
        var loaded = Assert.Single(store.GetPivots(c.Id));
        Assert.NotNull(loaded.InvestigatedAtUtc);
        Assert.Equal(Tone.Good, loaded.Report!.Sections[0].Lines[0].Tone);
    }
}
