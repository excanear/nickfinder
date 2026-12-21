using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NickFinder.Core.Osint;

/// <summary>
/// Investiga um pivô usando apenas fontes públicas e oficiais:
/// DNS (via DNS-over-HTTPS), RDAP (registro do domínio), Certificate Transparency (crt.sh),
/// a página inicial do domínio, Gravatar e, com chave do usuário, a API do Have I Been Pwned.
/// Toda resposta é guardada como evidência, com o SHA-256 registrado na fonte.
/// </summary>
public sealed partial class PivotInvestigator(SiteChecker checker, Func<byte[], string?>? saveEvidence, ISet<string> platformHosts)
{
    public const string DohUrl = "https://cloudflare-dns.com/dns-query";
    public const string RdapUrl = "https://rdap.org/domain/";
    public const string CrtUrl = "https://crt.sh/";
    public const string HibpUrl = "https://haveibeenpwned.com/api/v3/breachedaccount/";
    public const int MaxSubdomains = 300;

    /// <summary>Chave da API do Have I Been Pwned. Sem ela a consulta de vazamentos é pulada.</summary>
    public string? HibpApiKey { get; set; }

    private readonly List<PivotSource> _sources = [];
    private readonly List<PivotLead> _leads = [];

    public async Task<PivotReport> InvestigateAsync(PivotKind kind, string value, CancellationToken ct)
    {
        _sources.Clear();
        _leads.Clear();
        var sections = kind switch
        {
            PivotKind.Domain => await DomainAsync(value, ct).ConfigureAwait(false),
            PivotKind.Email => await EmailAsync(value, ct).ConfigureAwait(false),
            _ => [new PivotSection("Username", [new PivotLine("Próximo passo", "Use \"Verificar nos sites\" para procurar este username nos ~650 sites do catálogo.")])],
        };
        var leads = _leads
            .Where(l => !(l.Kind == kind && l.Value.Equals(value, StringComparison.OrdinalIgnoreCase)))
            .GroupBy(l => (l.Kind, l.Value.ToLowerInvariant())).Select(g => g.First()).ToList();
        return new PivotReport(sections, leads, _sources.ToList(), DateTimeOffset.UtcNow);
    }

    // ---------------- Domínio ----------------

    private async Task<List<PivotSection>> DomainAsync(string domain, CancellationToken ct)
    {
        var sections = new List<PivotSection>();

        var a = await DnsAsync(domain, "A", ct);
        if (a.Status == 3)
        {
            sections.Add(new PivotSection("DNS", [new PivotLine("Resultado", "O domínio não existe (NXDOMAIN).", Tone.Bad)]));
            sections.Add(await RdapAsync(domain, ct));
            return sections;
        }
        var aaaa = await DnsAsync(domain, "AAAA", ct);
        var mx = await DnsAsync(domain, "MX", ct);
        var ns = await DnsAsync(domain, "NS", ct);
        var txt = await DnsAsync(domain, "TXT", ct);
        var dmarc = await DnsAsync($"_dmarc.{domain}", "TXT", ct);

        var dns = new List<PivotLine>();
        void AddRecords(string label, DnsAnswer answer)
        {
            if (answer.Failed) dns.Add(new PivotLine(label, "Consulta falhou", Tone.Warn));
            else if (answer.Data.Count == 0) dns.Add(new PivotLine(label, "—"));
            else dns.Add(new PivotLine(label, string.Join("\n", answer.Data.Take(12))));
        }
        AddRecords("A", a);
        AddRecords("AAAA", aaaa);
        AddRecords("MX", mx);
        AddRecords("NS", ns);
        var otherTxt = txt.Data.Where(t => !t.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)).ToList();
        if (otherTxt.Count > 0)
            dns.Add(new PivotLine("TXT", string.Join("\n", otherTxt.Take(12).Select(t => t.Length > 140 ? t[..140] + "…" : t))));
        sections.Add(new PivotSection("DNS", dns, VerificationHints(otherTxt)));

        if (!txt.Failed && !dmarc.Failed)
            sections.Add(EmailSecurity.Assess(txt.Data, dmarc.Data, mx.Data.Count > 0 && !IsNullMx(mx.Data)));

        sections.Add(await RdapAsync(domain, ct));
        sections.Add(await CertificatesAsync(domain, ct));
        sections.Add(await WebsiteAsync(domain, ct));
        return sections;
    }

    /// <summary>Tokens de verificação em TXT revelam serviços usados pela organização.</summary>
    private static string? VerificationHints(List<string> txt)
    {
        var services = new (string Prefix, string Name)[]
        {
            ("google-site-verification", "Google Workspace/Search Console"), ("MS=", "Microsoft 365"), ("facebook-domain-verification", "Facebook"),
            ("apple-domain-verification", "Apple"), ("atlassian-domain-verification", "Atlassian"), ("docusign", "DocuSign"),
            ("stripe-verification", "Stripe"), ("adobe-idp-site-verification", "Adobe"), ("zoom-domain-verification", "Zoom"),
            ("slack-domain-verification", "Slack"), ("hubspot", "HubSpot"), ("amazonses", "Amazon SES"), ("_github-challenge", "GitHub"),
            ("openai-domain-verification", "OpenAI"), ("dropbox-domain-verification", "Dropbox"), ("cisco-ci-domain-verification", "Cisco Webex"),
        };
        var found = services.Where(s => txt.Any(t => t.StartsWith(s.Prefix, StringComparison.OrdinalIgnoreCase))).Select(s => s.Name).Distinct().ToList();
        return found.Count == 0 ? null : $"Registros de verificação indicam uso de: {string.Join(", ", found)}.";
    }

    /// <summary>MX "0 ." (RFC 7505): o domínio declara que não recebe e-mail.</summary>
    private static bool IsNullMx(IReadOnlyList<string> mx) => mx.Count == 1 && mx[0].Trim() is "0" or "0 .";

    private sealed record DnsAnswer(int Status, IReadOnlyList<string> Data, bool Failed);

    private async Task<DnsAnswer> DnsAsync(string name, string type, CancellationToken ct)
    {
        var url = $"{DohUrl}?name={Uri.EscapeDataString(name)}&type={type}";
        var result = await GetAsync($"DNS {type} {name}", url, new Dictionary<string, string> { ["Accept"] = "application/dns-json" }, ct);
        if (result is null || result.Status != 200) return new DnsAnswer(-1, [], true);
        try
        {
            using var doc = JsonDocument.Parse(result.Body);
            var status = doc.RootElement.TryGetProperty("Status", out var s) ? s.GetInt32() : -1;
            var data = new List<string>();
            var typeCode = type switch { "A" => 1, "NS" => 2, "MX" => 15, "TXT" => 16, "AAAA" => 28, _ => 0 };
            if (doc.RootElement.TryGetProperty("Answer", out var answers))
                foreach (var answer in answers.EnumerateArray())
                {
                    if (answer.TryGetProperty("type", out var t) && t.GetInt32() != typeCode) continue;
                    var value = answer.GetProperty("data").GetString() ?? "";
                    if (type == "TXT") value = string.Concat(TxtChunk().Matches(value).Select(m => m.Groups[1].Value)) is { Length: > 0 } joined ? joined : value.Trim('"');
                    data.Add(value.TrimEnd('.'));
                }
            if (type == "MX") data = data.OrderBy(d => int.TryParse(d.Split(' ')[0], out var p) ? p : 99).ToList();
            return new DnsAnswer(status, data, false);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            return new DnsAnswer(-1, [], true);
        }
    }

    private async Task<PivotSection> RdapAsync(string domain, CancellationToken ct)
    {
        const string title = "Registro (RDAP)";
        var result = await GetAsync("RDAP", RdapUrl + Uri.EscapeDataString(domain), new Dictionary<string, string> { ["Accept"] = "application/rdap+json" }, ct);
        if (result is null) return new PivotSection(title, [new PivotLine("Resultado", "Consulta falhou.", Tone.Warn)]);
        if (result.Status == 404) return new PivotSection(title, [new PivotLine("Resultado", "Sem registro RDAP para este domínio (alguns domínios de país não publicam RDAP).")]);
        if (result.Status != 200) return new PivotSection(title, [new PivotLine("Resultado", $"HTTP {result.Status}", Tone.Warn)]);

        var lines = new List<PivotLine>();
        try
        {
            using var doc = JsonDocument.Parse(result.Body);
            var root = doc.RootElement;
            if (root.TryGetProperty("entities", out var entities))
                foreach (var e in entities.EnumerateArray())
                    if (e.TryGetProperty("roles", out var roles) && roles.EnumerateArray().Any(r => r.GetString() == "registrar"))
                    {
                        lines.Add(new PivotLine("Registrador", VcardName(e) ?? "—"));
                        break;
                    }
            if (root.TryGetProperty("events", out var events))
            {
                foreach (var ev in events.EnumerateArray())
                {
                    var action = ev.GetProperty("eventAction").GetString();
                    if (!DateTimeOffset.TryParse(ev.GetProperty("eventDate").GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)) continue;
                    switch (action)
                    {
                        case "registration":
                            var age = DateTimeOffset.UtcNow - date;
                            var tone = age.TotalDays < 90 ? Tone.Warn : Tone.Normal;
                            var ageText = age.TotalDays < 90 ? $"há {age.TotalDays:F0} dias. Domínio recente: comum em phishing." : $"há {age.TotalDays / 365.25:F1} anos";
                            lines.Add(new PivotLine("Registrado em", $"{date:yyyy-MM-dd} ({ageText})", tone));
                            break;
                        case "expiration":
                            var left = date - DateTimeOffset.UtcNow;
                            lines.Add(new PivotLine("Expira em", $"{date:yyyy-MM-dd}", left.TotalDays < 30 ? Tone.Warn : Tone.Normal));
                            break;
                        case "last changed":
                            lines.Add(new PivotLine("Última alteração", $"{date:yyyy-MM-dd}"));
                            break;
                    }
                }
            }
            if (root.TryGetProperty("nameservers", out var nss))
                lines.Add(new PivotLine("Nameservers", string.Join("\n", nss.EnumerateArray()
                    .Select(n => n.TryGetProperty("ldhName", out var l) ? l.GetString()?.ToLowerInvariant() : null).OfType<string>())));
            if (root.TryGetProperty("status", out var status))
                lines.Add(new PivotLine("Status", string.Join(", ", status.EnumerateArray().Select(s => s.GetString()))));
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            lines.Add(new PivotLine("Resultado", "Resposta RDAP em formato inesperado.", Tone.Warn));
        }
        return new PivotSection(title, lines, "Dados do titular costumam vir ocultos por privacidade (LGPD/GDPR).");
    }

    private static string? VcardName(JsonElement entity)
    {
        if (!entity.TryGetProperty("vcardArray", out var vcard) || vcard.GetArrayLength() < 2) return null;
        foreach (var item in vcard[1].EnumerateArray())
            if (item.GetArrayLength() >= 4 && item[0].GetString() == "fn") return item[3].GetString();
        return null;
    }

    private async Task<PivotSection> CertificatesAsync(string domain, CancellationToken ct)
    {
        const string title = "Subdomínios em certificados públicos";
        var url = $"{CrtUrl}?q={Uri.EscapeDataString("%." + domain)}&output=json";
        var result = await GetAsync("Certificate Transparency (crt.sh)", url, null, ct);
        if (result is null || result.Status != 200)
            return new PivotSection(title, [new PivotLine("Resultado", "crt.sh não respondeu. Ele costuma ficar lento; tente investigar de novo mais tarde.", Tone.Warn)]);

        // Leitura por expressão regular: a resposta pode ter sido cortada no limite de tamanho.
        var text = Encoding.UTF8.GetString(result.Body);
        var names = new SortedSet<string>(StringComparer.Ordinal);
        foreach (Match m in CrtName().Matches(text))
            foreach (var raw in Regex.Unescape(m.Groups[1].Value).Split('\n'))
            {
                var name = raw.Trim().ToLowerInvariant().TrimStart('*', '.');
                if (name == domain || name.EndsWith("." + domain)) names.Add(name);
            }
        names.Remove(domain);
        if (names.Count == 0) return new PivotSection(title, [new PivotLine("Resultado", "Nenhum subdomínio encontrado.")]);

        string[] sensitive = ["dev", "staging", "stage", "test", "qa", "uat", "admin", "vpn", "jenkins", "git", "gitlab", "jira", "internal", "intranet", "old", "backup", "beta", "api", "sso", "mail", "owa", "remote", "citrix"];
        var lines = names.Take(MaxSubdomains).Select(n =>
        {
            var label = n[..^(domain.Length + 1)];
            var hit = label.Split('.', '-').Any(sensitive.Contains);
            return new PivotLine(hit ? "Atenção" : "", n, hit ? Tone.Warn : Tone.Normal, $"https://{n}");
        }).ToList();
        var note = (names.Count == 1 ? "1 nome encontrado" : $"{names.Count} nomes distintos") + " em certificados emitidos para o domínio." +
                   (names.Count > MaxSubdomains ? $" Mostrando os primeiros {MaxSubdomains}." : "") +
                   " Nomes como dev, staging, vpn e admin costumam ser superfície de ataque interessante.";
        return new PivotSection(title, lines, note);
    }

    private async Task<PivotSection> WebsiteAsync(string domain, CancellationToken ct)
    {
        const string title = "Site";
        var result = await GetAsync("Página inicial", $"https://{domain}/", null, ct);
        if (result is null || result.Status >= 400)
            result = await GetAsync("Página inicial (http)", $"http://{domain}/", null, ct) ?? result;
        if (result is null) return new PivotSection(title, [new PivotLine("Resultado", "Sem resposta na porta 443 nem na 80.")]);

        var lines = new List<PivotLine>
        {
            new("Endereço final", result.FinalUrl, Tone.Normal, result.FinalUrl),
            new("HTTP", result.Status.ToString(), result.Status >= 400 ? Tone.Warn : Tone.Normal),
        };
        if (result.FinalUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            lines.Add(new PivotLine("HTTPS", "O site termina em HTTP sem criptografia.", Tone.Warn));

        var html = Encoding.UTF8.GetString(result.Body);
        var title_ = TitleTag().Match(html);
        if (title_.Success) lines.Add(new PivotLine("Título", System.Net.WebUtility.HtmlDecode(title_.Groups[1].Value).Trim()));

        // Links para redes sociais viram pivôs de username; e-mails publicados viram pivôs de e-mail.
        var links = Href().Matches(html).Select(m => System.Net.WebUtility.HtmlDecode(m.Groups[1].Value))
            .Where(h => h.StartsWith("http", StringComparison.OrdinalIgnoreCase)).Distinct().Take(400).ToList();
        var social = PivotDiscovery.FromLinks(links, $"site {domain}", platformHosts).Where(l => l.Kind == PivotKind.Username).ToList();
        _leads.AddRange(social);
        if (social.Count > 0) lines.Add(new PivotLine("Redes sociais", string.Join("\n", social.Select(s => $"{s.Value}  ({s.Source[(s.Source.IndexOf('(') + 1)..].TrimEnd(')')})"))));

        var emails = MetadataExtractor.EmailInText().Matches(html).Select(m => m.Value.ToLowerInvariant())
            .Where(e => !Regex.IsMatch(e, @"\.(png|jpe?g|gif|webp|svg|css|js)$")).Distinct().Take(20).ToList();
        foreach (var e in emails) _leads.Add(new PivotLead(PivotKind.Email, e, $"site {domain}"));
        if (emails.Count > 0) lines.Add(new PivotLine("E-mails publicados", string.Join("\n", emails)));
        return new PivotSection(title, lines);
    }

    // ---------------- E-mail ----------------

    private async Task<List<PivotSection>> EmailAsync(string email, CancellationToken ct)
    {
        var sections = new List<PivotSection>();
        var domain = email[(email.IndexOf('@') + 1)..];
        var free = PivotDiscovery.IsFreeMailDomain(domain);

        var mx = await DnsAsync(domain, "MX", ct);
        var basics = new List<PivotLine>
        {
            new("Domínio", domain),
            new("Tipo", free ? "Provedor de e-mail gratuito ou pessoal" : "Domínio próprio (pessoal ou de empresa)"),
            mx.Failed
                ? new PivotLine("Recebe e-mail", "Consulta falhou", Tone.Warn)
                : IsNullMx(mx.Data)
                    ? new PivotLine("Recebe e-mail", "Não: o domínio publica MX nulo (RFC 7505), ou seja, declara que não recebe e-mail.", Tone.Bad)
                : mx.Data.Count > 0
                    ? new PivotLine("Recebe e-mail", $"Sim. MX: {string.Join(", ", mx.Data.Take(3))}", Tone.Good)
                    : new PivotLine("Recebe e-mail", "Não: o domínio não tem MX. O endereço provavelmente não funciona.", Tone.Bad),
        };
        sections.Add(new PivotSection("Endereço", basics, free ? null : "O domínio também foi sugerido como pivô."));
        if (!free) _leads.Add(new PivotLead(PivotKind.Domain, domain, $"e-mail {email}"));

        sections.Add(await GravatarAsync(email, ct));
        sections.Add(await BreachesAsync(email, ct));
        return sections;
    }

    private async Task<PivotSection> GravatarAsync(string email, CancellationToken ct)
    {
        const string title = "Gravatar";
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email.Trim().ToLowerInvariant()))).ToLowerInvariant();
        var result = await GetAsync("Gravatar", $"https://gravatar.com/{hash}.json", null, ct);
        if (result is null) return new PivotSection(title, [new PivotLine("Resultado", "Consulta falhou.", Tone.Warn)]);
        if (result.Status == 404) return new PivotSection(title, [new PivotLine("Resultado", "Nenhum perfil público associado a este e-mail.")]);
        if (result.Status != 200) return new PivotSection(title, [new PivotLine("Resultado", $"HTTP {result.Status}", Tone.Warn)]);

        var lines = new List<PivotLine>();
        try
        {
            using var doc = JsonDocument.Parse(result.Body);
            var entry = doc.RootElement.GetProperty("entry")[0];
            string? S(string key) => entry.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            lines.Add(new PivotLine("Perfil", "Existe um perfil público para este e-mail.", Tone.Warn, S("profileUrl")));
            if (S("displayName") is { Length: > 0 } dn) lines.Add(new PivotLine("Nome", dn));
            if (S("preferredUsername") is { Length: > 0 } pu)
            {
                lines.Add(new PivotLine("Username", pu));
                _leads.Add(new PivotLead(PivotKind.Username, pu, "Gravatar"));
            }
            if (S("aboutMe") is { Length: > 0 } about) lines.Add(new PivotLine("Sobre", about.Length > 300 ? about[..300] + "…" : about));
            if (S("currentLocation") is { Length: > 0 } loc) lines.Add(new PivotLine("Local", loc));
            if (S("thumbnailUrl") is { Length: > 0 } thumb) lines.Add(new PivotLine("Foto", thumb, Tone.Normal, thumb));

            var links = new List<string>();
            if (entry.TryGetProperty("accounts", out var accounts))
                links.AddRange(accounts.EnumerateArray().Select(a => a.TryGetProperty("url", out var u) ? u.GetString() : null).OfType<string>());
            if (entry.TryGetProperty("urls", out var urls))
                links.AddRange(urls.EnumerateArray().Select(a => a.TryGetProperty("value", out var u) ? u.GetString() : null).OfType<string>());
            if (links.Count > 0)
            {
                lines.Add(new PivotLine("Links", string.Join("\n", links.Distinct())));
                _leads.AddRange(PivotDiscovery.FromLinks(links, "Gravatar", platformHosts));
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or IndexOutOfRangeException)
        {
            lines.Add(new PivotLine("Resultado", "Resposta em formato inesperado.", Tone.Warn));
        }
        return new PivotSection(title, lines);
    }

    private async Task<PivotSection> BreachesAsync(string email, CancellationToken ct)
    {
        const string title = "Vazamentos (Have I Been Pwned)";
        if (string.IsNullOrWhiteSpace(HibpApiKey))
            return new PivotSection(title, [], "Para consultar vazamentos, informe sua chave da API do Have I Been Pwned em Configurações.");

        var url = $"{HibpUrl}{Uri.EscapeDataString(email)}?truncateResponse=false";
        var result = await GetAsync("Have I Been Pwned", url, new Dictionary<string, string>
        {
            ["hibp-api-key"] = HibpApiKey!,
        }, ct);
        if (result is null) return new PivotSection(title, [new PivotLine("Resultado", "Consulta falhou.", Tone.Warn)]);
        switch (result.Status)
        {
            case 404:
                return new PivotSection(title, [new PivotLine("Resultado", "O e-mail não aparece em nenhum vazamento conhecido.", Tone.Good)]);
            case 401:
                return new PivotSection(title, [new PivotLine("Resultado", "Chave da API recusada. Confira a chave em Configurações.", Tone.Warn)]);
            case 429:
                return new PivotSection(title, [new PivotLine("Resultado", "Limite de consultas da API atingido. Tente de novo em instantes.", Tone.Warn)]);
            case not 200:
                return new PivotSection(title, [new PivotLine("Resultado", $"HTTP {result.Status}", Tone.Warn)]);
        }

        var lines = new List<PivotLine>();
        try
        {
            using var doc = JsonDocument.Parse(result.Body);
            foreach (var b in doc.RootElement.EnumerateArray().OrderByDescending(b => b.TryGetProperty("BreachDate", out var d) ? d.GetString() : ""))
            {
                var name = b.TryGetProperty("Title", out var t) ? t.GetString() : b.GetProperty("Name").GetString();
                var date = b.TryGetProperty("BreachDate", out var d) ? d.GetString() : "";
                var classes = b.TryGetProperty("DataClasses", out var dc) ? string.Join(", ", dc.EnumerateArray().Select(x => x.GetString())) : "";
                var passwords = classes.Contains("Password", StringComparison.OrdinalIgnoreCase);
                lines.Add(new PivotLine($"{name} ({date})", classes, passwords ? Tone.Bad : Tone.Warn));
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            lines.Add(new PivotLine("Resultado", "Resposta em formato inesperado.", Tone.Warn));
        }
        return new PivotSection(title, lines, $"{lines.Count} vazamentos. Dados: Have I Been Pwned (haveibeenpwned.com).");
    }

    // ---------------- Infra ----------------

    /// <summary>
    /// Nas fontes de pivô (APIs públicas) o app se identifica como ele mesmo, e não como navegador:
    /// é o que esses serviços pedem (o rdap.org, por exemplo, recusa User-Agents de navegador).
    /// </summary>
    public const string UserAgent = "NickFinder-OSINT/1.3";

    private async Task<SiteChecker.FetchResult?> GetAsync(string name, string url, IReadOnlyDictionary<string, string>? headers, CancellationToken ct)
    {
        var all = new Dictionary<string, string>(headers ?? new Dictionary<string, string>()) { ["User-Agent"] = UserAgent };
        var result = await checker.FetchAsync(url, all, ct).ConfigureAwait(false);
        string? sha = null;
        if (result is { Body.Length: > 0 })
        {
            sha = Convert.ToHexString(SHA256.HashData(result.Body)).ToLowerInvariant();
            saveEvidence?.Invoke(result.Body);
        }
        // A chave do HIBP nunca vai para o registro: só a URL pública.
        _sources.Add(new PivotSource(name, url, result?.Status ?? 0, sha));
        return result;
    }

    [GeneratedRegex(@"""([^""]*)""")]
    private static partial Regex TxtChunk();

    [GeneratedRegex(@"""name_value""\s*:\s*""((?:[^""\\]|\\.)*)""")]
    private static partial Regex CrtName();

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleTag();

    [GeneratedRegex(@"href\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex Href();
}
