namespace NickFinder.Core.Osint;

/// <summary>
/// Acha e-mails, domínios próprios e usernames em outras redes a partir do que já foi coletado.
/// Domínios de plataformas (github.com, twitter.com, sites do catálogo) não viram pivô de domínio:
/// não são da pessoa. Um link para um perfil numa rede conhecida vira pivô de username.
/// </summary>
public static class PivotDiscovery
{
    /// <summary>Redes onde o primeiro trecho do caminho é o username.</summary>
    private static readonly Dictionary<string, string> SocialHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["twitter.com"] = "Twitter/X", ["x.com"] = "Twitter/X", ["github.com"] = "GitHub", ["gitlab.com"] = "GitLab",
        ["instagram.com"] = "Instagram", ["facebook.com"] = "Facebook", ["youtube.com"] = "YouTube", ["tiktok.com"] = "TikTok",
        ["linkedin.com"] = "LinkedIn", ["reddit.com"] = "Reddit", ["medium.com"] = "Medium", ["t.me"] = "Telegram",
        ["twitch.tv"] = "Twitch", ["bsky.app"] = "Bluesky", ["threads.net"] = "Threads", ["keybase.io"] = "Keybase",
        ["mastodon.social"] = "Mastodon", ["fosstodon.org"] = "Mastodon", ["hachyderm.io"] = "Mastodon", ["infosec.exchange"] = "Mastodon",
        ["soundcloud.com"] = "SoundCloud", ["behance.net"] = "Behance", ["dribbble.com"] = "Dribbble", ["pinterest.com"] = "Pinterest",
        ["dev.to"] = "dev.to", ["hackerone.com"] = "HackerOne", ["bugcrowd.com"] = "Bugcrowd", ["tryhackme.com"] = "TryHackMe",
    };

    private static readonly string[] NotUsernames =
    [
        "about", "home", "login", "signup", "share", "intent", "search", "explore", "settings", "help", "privacy", "terms",
        "policies", "watch", "channel", "c", "user", "users", "in", "company", "pages", "groups", "hashtag", "status", "p", "r",
        "u", "profile", "people", "sharer", "dialog", "embed", "orgs", "features", "pricing", "blog", "jobs", "legal",
    ];

    /// <summary>Hosts que nunca são domínio pessoal: provedores de e-mail, encurtadores, CDNs.</summary>
    private static readonly HashSet<string> CommonHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com", "proton.me",
        "protonmail.com", "pm.me", "gmx.com", "gmx.net", "aol.com", "yandex.ru", "mail.ru", "qq.com", "163.com", "uol.com.br",
        "bol.com.br", "terra.com.br", "zoho.com", "tutanota.com", "hey.com", "fastmail.com",
        "bit.ly", "t.co", "goo.gl", "linktr.ee", "lnk.bio", "beacons.ai", "carrd.co", "about.me", "youtu.be", "wa.me",
        "google.com", "apple.com", "microsoft.com", "amazon.com", "wikipedia.org", "discord.gg", "discord.com", "patreon.com",
        "ko-fi.com", "buymeacoffee.com", "paypal.me", "paypal.com", "github.io", "gitbook.io", "notion.site", "substack.com",
        "wordpress.com", "blogspot.com", "tumblr.com", "spotify.com", "steamcommunity.com", "itch.io",
    };

    /// <summary>Provedores de e-mail gratuitos: o domínio não diz nada sobre a pessoa.</summary>
    public static bool IsFreeMailDomain(string domain) => CommonHosts.Contains(domain) && !domain.Contains('/');

    public static HashSet<string> PlatformHosts(SiteCatalog catalog)
    {
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var site in catalog.Sites)
            foreach (var url in new[] { site.UriCheck, site.UriPretty })
                if (url is not null && Uri.TryCreate(url.Replace("{account}", "x"), UriKind.Absolute, out var uri))
                    hosts.Add(Registrable(MetadataExtractor.HostOf(uri)));
        foreach (var h in SocialHosts.Keys) hosts.Add(h);
        foreach (var h in CommonHosts) hosts.Add(h);
        return hosts;
    }

    public static List<PivotLead> FromProfiles(IReadOnlyList<ProfileNode> nodes, ISet<string> platformHosts)
    {
        var leads = new List<PivotLead>();
        foreach (var n in nodes)
        {
            var source = $"perfil {n.Site}";
            foreach (var email in n.Meta.Emails) leads.Add(new PivotLead(PivotKind.Email, email, source));
            leads.AddRange(FromLinks(n.Meta.Links, source, platformHosts, n.Username));
        }
        foreach (var email in leads.Where(l => l.Kind == PivotKind.Email).ToList())
        {
            var domain = email.Value[(email.Value.IndexOf('@') + 1)..];
            if (!IsFreeMailDomain(domain) && !platformHosts.Contains(Registrable(domain)))
                leads.Add(new PivotLead(PivotKind.Domain, domain, $"e-mail {email.Value}"));
        }
        return Dedupe(leads);
    }

    /// <summary>Links → usernames em redes conhecidas, ou domínios próprios.</summary>
    public static List<PivotLead> FromLinks(IEnumerable<string> links, string source, ISet<string> platformHosts, string? knownUsername = null)
    {
        var leads = new List<PivotLead>();
        foreach (var link in links)
        {
            if (!Uri.TryCreate(link, UriKind.Absolute, out var uri)) continue;
            var host = MetadataExtractor.HostOf(uri);
            var registrable = Registrable(host);
            if (SocialHosts.TryGetValue(registrable, out var network) || SocialHosts.TryGetValue(host, out network))
            {
                var user = UsernameFromPath(uri);
                if (user is not null && !user.Equals(knownUsername, StringComparison.OrdinalIgnoreCase))
                    leads.Add(new PivotLead(PivotKind.Username, user, $"{source} ({network})"));
                continue;
            }
            if (platformHosts.Contains(registrable) || platformHosts.Contains(host) || CommonHosts.Contains(registrable) || CommonHosts.Contains(host)) continue;
            // Canal ou perfil em outra plataforma (instância PeerTube, Mastodon, fórum): o domínio não é da pessoa.
            var path = uri.AbsolutePath.ToLowerInvariant();
            string[] profilePaths = ["/@", "/video-channels/", "/accounts/", "/users/", "/user/", "/u/", "/profile", "/channel", "/c/", "/members/", "/author/"];
            if (profilePaths.Any(path.StartsWith)) continue;
            if (PivotText.Domain().IsMatch(host)) leads.Add(new PivotLead(PivotKind.Domain, host, source));
        }
        return leads;
    }

    private static string? UsernameFromPath(Uri uri)
    {
        var parts = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return null;
        var first = Uri.UnescapeDataString(parts[0]).TrimStart('@');
        // linkedin.com/in/fulano, reddit.com/user/fulano, youtube.com/@fulano
        if (first is "in" or "user" or "u" && parts.Length > 1) first = Uri.UnescapeDataString(parts[1]).TrimStart('@');
        if (first.Length < 2 || first.Length > 40 || NotUsernames.Contains(first.ToLowerInvariant())) return null;
        return first.All(c => char.IsLetterOrDigit(c) || c is '_' or '.' or '-') ? first : null;
    }

    /// <summary>"blog.fulano.com.br" vira "fulano.com.br"; aproximação sem a lista pública de sufixos.</summary>
    public static string Registrable(string host)
    {
        var parts = host.ToLowerInvariant().Split('.');
        if (parts.Length <= 2) return host.ToLowerInvariant();
        var secondLevel = parts[^2] is "com" or "net" or "org" or "gov" or "edu" or "co" or "ac" or "gob" or "nom" or "blog";
        return string.Join('.', parts.TakeLast(secondLevel && parts[^1].Length == 2 ? 3 : 2));
    }

    private static List<PivotLead> Dedupe(List<PivotLead> leads) =>
        leads.GroupBy(l => (l.Kind, l.Value.ToLowerInvariant())).Select(g => g.First()).ToList();
}
