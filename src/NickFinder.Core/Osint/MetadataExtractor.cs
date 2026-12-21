using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NickFinder.Core.Osint;

/// <summary>Dados públicos tirados da página (ou resposta JSON) de um perfil.</summary>
public sealed record ProfileMetadata(
    string? DisplayName,
    string? Bio,
    string? Location,
    string? AvatarUrl,
    IReadOnlyList<string> Links)
{
    public static readonly ProfileMetadata Empty = new(null, null, null, null, []);

    /// <summary>E-mails publicados no perfil (campo de API, link mailto ou texto da bio).</summary>
    public IReadOnlyList<string> Emails { get; init; } = [];

    public bool HasAny => DisplayName is not null || Bio is not null || Location is not null || AvatarUrl is not null || Links.Count > 0 || Emails.Count > 0;
}

/// <summary>
/// Extrai nome, bio, localização, foto e links de uma resposta já coletada.
/// Lê meta tags (Open Graph, Twitter), JSON-LD, links rel="me" e respostas JSON de APIs.
/// Não faz nenhuma requisição.
/// </summary>
public static partial class MetadataExtractor
{
    private const int MaxChars = 1_500_000;
    private const int MaxLinks = 30;

    /// <summary>
    /// Objetos que costumam embrulhar o perfil numa resposta de API. Fora deles, um campo "name"
    /// costuma ser outra coisa (um rank, uma moeda, um status), então não é lido.
    /// </summary>
    private static readonly HashSet<string> Wrappers =
    [
        "data", "user", "users", "profile", "account", "person", "author", "owner", "member", "channel", "result", "results",
        "them", "basics", "attributes", "node", "entity", "@graph", "mainentity", "graphql",
    ];

    /// <summary>Palavras que indicam que o texto é um título de página, não o nome de alguém.</summary>
    private static readonly string[] NotNameWords =
    [
        "overview", "stats", "statistics", "dashboard", "blog", "music", "stream", "channel", "videos", "portfolio", "profil", "perfil",
        "profile", "user", "usuario", "usuário", "użytkownika", "пользователь", "портфолио", "account", "page", "member", "forum",
        "kyu", "dollar", "games", "followers", "welcome", "official", "homepage", "download", "gifs", "system", "chat",
    ];

    public static ProfileMetadata Extract(byte[] body, string sourceUrl, string siteName, string username)
    {
        if (body.Length == 0) return ProfileMetadata.Empty;
        var text = Encoding.UTF8.GetString(body, 0, Math.Min(body.Length, MaxChars));
        var collector = new Collector(sourceUrl, siteName, username);

        var trimmed = text.TrimStart('\uFEFF', ' ', '\r', '\n', '\t');
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                collector.FromJson(doc.RootElement, 0);
            }
            catch (JsonException)
            {
                // Não era JSON de verdade; tenta como HTML.
                collector.FromHtml(text);
            }
        }
        else
        {
            collector.FromHtml(text);
        }
        return collector.Build();
    }

    // ---------- Normalização compartilhada com a correlação ----------

    /// <summary>"https://www.Site.com/a/b/?x=1#y" vira "site.com/a/b".</summary>
    public static string? NormalizeUrl(string url)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) return null;
        var host = HostOf(uri);
        var path = uri.AbsolutePath.TrimEnd('/').ToLowerInvariant();
        return host + path;
    }

    public static string HostOf(Uri uri)
    {
        var host = uri.Host.ToLowerInvariant();
        return host.StartsWith("www.") ? host[4..] : host;
    }

    // ---------- Coleta ----------

    private sealed class Collector(string sourceUrl, string siteName, string username)
    {
        private readonly Uri? _source = Uri.TryCreate(sourceUrl, UriKind.Absolute, out var u) ? u : null;
        private readonly List<(int Priority, string Value)> _names = [];
        private readonly List<(int Priority, string Value)> _bios = [];
        private readonly List<(int Priority, string Value)> _locations = [];
        private readonly List<(int Priority, string Value)> _avatars = [];
        private readonly List<string> _links = [];
        private readonly HashSet<string> _linkKeys = [];
        private readonly List<string> _emails = [];

        private void AddEmail(string raw)
        {
            var email = WebUtility.UrlDecode(raw.Trim().Trim('.', ',', ';', ')', '(', '<', '>')).ToLowerInvariant();
            var q = email.IndexOf('?');
            if (q >= 0) email = email[..q];
            if (!EmailInText().IsMatch(email) || email.Length > 120 || _emails.Contains(email) || _emails.Count >= 10) return;
            var domain = email[(email.IndexOf('@') + 1)..];
            // E-mails do próprio site (suporte, privacidade) não são do perfil.
            if (SiteHost.Length > 0 && (domain == SiteHost || domain.EndsWith("." + SiteHost) || SiteHost.EndsWith("." + domain))) return;
            string[] junk = ["example.com", "example.org", "sentry.io", "wixpress.com", "domain.com", "email.com"];
            if (IsSiteBrand(email)) return;
            if (junk.Contains(domain) || email.StartsWith("noreply@") || email.StartsWith("no-reply@")) return;
            if (domain.EndsWith(".png") || domain.EndsWith(".jpg") || domain.EndsWith(".webp") || domain.EndsWith(".svg")) return;
            _emails.Add(email);
        }

        private string SiteHost => _source is null ? "" : HostOf(_source);

        /// <summary>
        /// Marca do site ("chocolatey", "hackaday", "jbzd"): links e e-mails com a marca são do site
        /// (redes oficiais, contato, suporte) e não da pessoa, a menos que também tragam o username.
        /// </summary>
        private string[]? _brand;
        private string[] Brand => _brand ??= BuildBrand();

        private string[] BuildBrand()
        {
            var tokens = Correlator.Tokens(siteName).ToList();
            if (SiteHost.Length > 0)
            {
                var parts = SiteHost.Split('.');
                if (parts.Length >= 2) tokens.Add(parts[^2]);
            }
            var user = username.ToLowerInvariant();
            return tokens.Where(t => t.Length >= 4 && !user.Contains(t) && t is not ("username" or "user" or "profile" or "search" or "social"))
                .Distinct().ToArray();
        }

        private bool IsSiteBrand(string value)
        {
            var lower = value.ToLowerInvariant();
            return Brand.Any(lower.Contains) && !lower.Contains(username.ToLowerInvariant());
        }

        public ProfileMetadata Build()
        {
            static string? Best(List<(int Priority, string Value)> list) =>
                list.OrderBy(x => x.Priority).Select(x => x.Value).FirstOrDefault();

            var bio = Best(_bios);
            if (bio is not null)
                foreach (Match m in UrlInText().Matches(bio))
                    AddLink(m.Value.TrimEnd('.', ',', ')', ';'));

            if (bio is not null)
                foreach (Match m in EmailInText().Matches(bio))
                    AddEmail(m.Value);

            return new ProfileMetadata(Best(_names), bio, Best(_locations), Best(_avatars), _links.ToList()) { Emails = _emails.ToList() };
        }

        // ----- JSON (APIs e JSON-LD) -----

        public void FromJson(JsonElement el, int depth)
        {
            if (depth > 4) return;
            switch (el.ValueKind)
            {
                case JsonValueKind.Object:
                    // Dados do próprio site no JSON-LD (organização, site, logo) não são do perfil.
                    if (el.TryGetProperty("@type", out var type) && type.ValueKind == JsonValueKind.String
                        && type.GetString() is "Organization" or "Corporation" or "WebSite" or "NewsMediaOrganization" or "LocalBusiness"
                            or "Brand" or "ImageObject" or "BreadcrumbList" or "SearchAction" or "SiteNavigationElement" or "SoftwareApplication")
                        return;
                    foreach (var prop in el.EnumerateObject())
                    {
                        var key = prop.Name.ToLowerInvariant().Replace("-", "_");
                        var value = prop.Value;
                        if (value.ValueKind == JsonValueKind.String)
                        {
                            Classify(key, value.GetString() ?? "", depth);
                        }
                        else if (value.ValueKind == JsonValueKind.Array && key is "sameas" or "same_as" or "links" or "urls" or "websites")
                        {
                            foreach (var item in value.EnumerateArray())
                            {
                                if (item.ValueKind == JsonValueKind.String) AddLink(item.GetString() ?? "");
                                else if (item.ValueKind == JsonValueKind.Object) FromJson(item, depth + 1);
                            }
                        }
                        else if (value.ValueKind == JsonValueKind.Object)
                        {
                            if (key is "address" && value.TryGetProperty("addressLocality", out var loc) && loc.ValueKind == JsonValueKind.String)
                                AddText(_locations, depth, loc.GetString());
                            else if (Wrappers.Contains(key))
                                FromJson(value, depth + 1);
                        }
                        else if (value.ValueKind == JsonValueKind.Array && Wrappers.Contains(key))
                        {
                            foreach (var item in value.EnumerateArray().Take(3)) FromJson(item, depth + 1);
                        }
                    }
                    break;
                case JsonValueKind.Array:
                    // Respostas em lista (ex.: JSON-LD com @graph): olha só os primeiros itens.
                    foreach (var item in el.EnumerateArray().Take(3)) FromJson(item, depth + 1);
                    break;
            }
        }

        private void Classify(string key, string value, int depth)
        {
            switch (key)
            {
                case "name" or "display_name" or "displayname" or "full_name" or "fullname" or "realname" or "real_name":
                    var name = CleanName(value);
                    if (name is not null) _names.Add((depth, name));
                    break;
                case "bio" or "description" or "about" or "about_me" or "summary" or "tagline" or "headline"
                    or "public_description" or "biography" or "status_message":
                    AddText(_bios, depth, value);
                    break;
                case "location" or "city" or "country" or "loc":
                    AddText(_locations, depth, value);
                    break;
                case "avatar_url" or "avatar" or "avatarurl" or "avatar_large" or "profile_image_url_https" or "profile_image_url"
                    or "picture" or "icon_img" or "photo" or "photo_url" or "image" or "profile_pic_url" or "avatar_template":
                    AddAvatar(value.Replace("{size}", "200"), depth, requireHint: false);
                    break;
                case "email" or "public_email" or "contact_email" or "mail" or "email_address":
                    AddEmail(value);
                    break;
                case "blog" or "website" or "websiteurl" or "website_url" or "homepage" or "home_page" or "url" or "link"
                    or "external_url" or "personal_url":
                    AddLink(value);
                    break;
            }
        }

        // ----- HTML -----

        public void FromHtml(string html)
        {
            foreach (Match tag in MetaTag().Matches(html))
            {
                var attrs = Attributes(tag.Value);
                var key = (attrs.GetValueOrDefault("property") ?? attrs.GetValueOrDefault("name") ?? attrs.GetValueOrDefault("itemprop") ?? "")
                    .ToLowerInvariant();
                if (!attrs.TryGetValue("content", out var content)) continue;
                switch (key)
                {
                    case "og:title" or "twitter:title" or "profile:name":
                        var name = CleanName(content);
                        if (name is not null) _names.Add((5, name));
                        break;
                    case "og:description" or "twitter:description" or "description":
                        AddText(_bios, key == "description" ? 7 : 6, content);
                        break;
                    case "og:image" or "twitter:image" or "twitter:image:src":
                        AddAvatar(content, 6, requireHint: true);
                        break;
                }
            }

            var title = TitleTag().Match(html);
            if (title.Success && CleanName(title.Groups[1].Value) is { } t) _names.Add((8, t));

            foreach (Match script in JsonLd().Matches(html))
            {
                try
                {
                    using var doc = JsonDocument.Parse(WebUtility.HtmlDecode(script.Groups[1].Value).Trim());
                    FromJson(doc.RootElement, 1);
                }
                catch (JsonException)
                {
                }
            }

            // rel="me" da pessoa e da barra social do site aparecem iguais no HTML. Links que citam a marca do site
            // são do site; os outros com a mesma classe CSS fazem parte da mesma barra e também são descartados.
            var relMe = new List<(string Href, string Class, bool Brand)>();
            foreach (Match a in AnchorOrLink().Matches(html))
            {
                var attrs = Attributes(a.Value);
                if (attrs.TryGetValue("href", out var mailto) && mailto.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                    AddEmail(mailto[7..]);
                if (attrs.TryGetValue("rel", out var rel) && rel.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains("me", StringComparer.OrdinalIgnoreCase)
                    && attrs.TryGetValue("href", out var href))
                {
                    var brand = IsSiteBrand($"{href} {attrs.GetValueOrDefault("aria-label")} {attrs.GetValueOrDefault("title")}");
                    relMe.Add((href, attrs.GetValueOrDefault("class") ?? "", brand));
                }
            }
            var siteClasses = relMe.Where(r => r.Brand && r.Class.Length > 0).Select(r => r.Class).ToHashSet();
            foreach (var (href, cls, brand) in relMe)
                if (!brand && !siteClasses.Contains(cls))
                    AddLink(href);
        }

        // ----- Adição com filtros -----

        private static void AddText(List<(int, string)> list, int priority, string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            var text = Whitespace().Replace(WebUtility.HtmlDecode(raw), " ").Trim();
            if (text.Length < 2) return;
            if (text.Length > 500) text = text[..500].TrimEnd() + "…";
            list.Add((priority, text));
        }

        private void AddAvatar(string raw, int priority, bool requireHint)
        {
            var url = Resolve(WebUtility.HtmlDecode(raw));
            if (url is null) return;
            var lower = url.ToLowerInvariant();
            string[] generic = ["logo", "default", "placeholder", "blank", "og-image", "og_image", "opengraph", "social", "share", "banner",
                "card", "favicon", "noavatar", "no_avatar", "anonymous", "guest", "missing", "/letter/", "identicon", "gravatar.jpg", "letter_avatar",
                "site_screenshots"];
            if (generic.Any(lower.Contains)) return;
            if (requireHint)
            {
                string[] hints = ["avatar", "profile", "user", "photo", "pfp", "picture", "/u/", username.ToLowerInvariant()];
                if (!hints.Any(lower.Contains)) return;
            }
            _avatars.Add((priority, url));
        }

        private void AddLink(string raw)
        {
            if (_links.Count >= MaxLinks) return;
            var url = Resolve(WebUtility.HtmlDecode(raw));
            if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out var uri)) return;
            var host = HostOf(uri);
            if (host.Length == 0 || host == SiteHost || host.EndsWith("." + SiteHost) || SiteHost.EndsWith("." + host)) return;
            string[] junk = ["schema.org", "w3.org", "ogp.me", "creativecommons.org", "googleapis.com", "gstatic.com", "cloudflare.com",
                "googletagmanager.com", "google-analytics.com", "doubleclick.net"];
            if (junk.Any(j => host == j || host.EndsWith("." + j))) return;
            var path = uri.AbsolutePath.ToLowerInvariant();
            if (path.Contains("/share") || path.Contains("/intent") || path.Contains("/sharer")) return;
            if (IsSiteBrand(url)) return;
            var key = NormalizeUrl(url);
            if (key is not null && _linkKeys.Add(key)) _links.Add(url);
        }

        private string? Resolve(string raw)
        {
            raw = raw.Trim();
            if (raw.Length == 0) return null;
            if (raw.StartsWith("//")) raw = "https:" + raw;
            if (Uri.TryCreate(raw, UriKind.Absolute, out var abs))
                return abs.Scheme is "http" or "https" ? abs.ToString() : null;
            if (_source is not null && Uri.TryCreate(_source, raw, out var rel)) return rel.ToString();
            if (!raw.Contains(' ') && raw.Contains('.') && !raw.StartsWith('/'))
                return Uri.TryCreate("https://" + raw, UriKind.Absolute, out var guess) ? guess.ToString() : null;
            return null;
        }

        /// <summary>
        /// Tira do título o nome do site, o próprio username e palavras genéricas.
        /// "torvalds (Linus Torvalds) · GitHub" vira "Linus Torvalds".
        /// </summary>
        private string? CleanName(string raw)
        {
            var text = Whitespace().Replace(WebUtility.HtmlDecode(raw), " ").Trim();
            if (text.Length == 0) return null;

            foreach (var part in Separators().Split(text))
            {
                var candidate = OnSite().Replace(part.Trim(), "").Trim();
                var paren = Parenthesized().Match(candidate);
                if (paren.Success)
                {
                    var outer = paren.Groups[1].Value.Trim();
                    var inner = paren.Groups[2].Value.Trim();
                    if (SameAsUsername(outer)) candidate = inner;
                    else if (SameAsUsername(inner)) candidate = outer;
                }
                candidate = ProfileWords().Replace(candidate.TrimStart('@'), "").Trim(' ', '-', ':', ',');
                candidate = OnSite().Replace(candidate, "").Trim();
                if (candidate.Length < 2 || candidate.Length > 60) continue;
                if (!LooksLikeName(candidate)) continue;
                // Igual ao username (sem espaço) não diz nada; "Ana Souza" para "anasouza" é mantido.
                if (candidate.Equals(username, StringComparison.OrdinalIgnoreCase)) continue;
                var compactCandidate = Plain(candidate);
                var compactSite = Plain(siteName);
                if (compactSite.Length > 0 && (compactCandidate.Contains(compactSite) || compactSite.Contains(compactCandidate))) continue;
                if (SiteHost.Length > 0 && candidate.Contains(SiteHost.Split('.')[0], StringComparison.OrdinalIgnoreCase)) continue;
                if (GenericTitle().IsMatch(candidate)) continue;
                return candidate;
            }
            return null;
        }

        private static string Plain(string s) => string.Concat(Correlator.Tokens(s));

        private static bool LooksLikeName(string candidate)
        {
            var words = candidate.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (words.Length > 5) return false;
            var digits = candidate.Count(char.IsDigit);
            if (digits > 0 && digits * 10 >= candidate.Length * 3) return false;
            if (IdLike().IsMatch(candidate)) return false;
            var lower = candidate.ToLowerInvariant();
            return !NotNameWords.Any(w => Regex.IsMatch(lower, $@"(^|\W){Regex.Escape(w)}(\W|$)"));
        }

        private bool SameAsUsername(string value) =>
            Compact(value) == Compact(username);

        private static string Compact(string s) => new(s.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
    }

    private static Dictionary<string, string> Attributes(string tag)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Attribute().Matches(tag))
            result.TryAdd(m.Groups[1].Value, m.Groups[3].Success ? m.Groups[3].Value : m.Groups[4].Value);
        return result;
    }

    [GeneratedRegex(@"<meta\s[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex MetaTag();

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleTag();

    [GeneratedRegex(@"<script[^>]*type\s*=\s*[""']application/ld\+json[""'][^>]*>(.*?)</script>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex JsonLd();

    [GeneratedRegex(@"<(?:a|link)\s[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex AnchorOrLink();

    [GeneratedRegex(@"([a-zA-Z_:\-]+)\s*=\s*(""([^""]*)""|'([^']*)')")]
    private static partial Regex Attribute();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    [GeneratedRegex(@"^(.*?)\s*\((.*?)\)\s*$")]
    private static partial Regex Parenthesized();

    [GeneratedRegex(@"\s+[|·•–—\-]\s+|\s*[|·•]\s*")]
    private static partial Regex Separators();

    [GeneratedRegex(@"('s\s+profile|’s\s+profile|\bprofile\s+of\b|\bperfil\s+de\b|\buser\s+profile\b|\bprofile\b|\bperfil\b)", RegexOptions.IgnoreCase)]
    private static partial Regex ProfileWords();

    [GeneratedRegex(@"^(home|login|log in|sign in|sign up|page not found|not found|error|404|user|users|member|members|account)$", RegexOptions.IgnoreCase)]
    private static partial Regex GenericTitle();

    [GeneratedRegex(@"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}", RegexOptions.IgnoreCase)]
    internal static partial Regex EmailInText();

    [GeneratedRegex(@"\s+on\s+\S.*$", RegexOptions.IgnoreCase)]
    private static partial Regex OnSite();

    [GeneratedRegex(@"^[a-z]{0,2}\d{3,}$|^id[:\s]?\d+$", RegexOptions.IgnoreCase)]
    private static partial Regex IdLike();

    [GeneratedRegex(@"https?://[^\s""'<>]+", RegexOptions.IgnoreCase)]
    private static partial Regex UrlInText();
}
