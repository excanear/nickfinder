using System.Globalization;
using System.Numerics;
using System.Text;

namespace NickFinder.Core.Osint;

/// <summary>Uma conta encontrada, com os dados extraídos do perfil.</summary>
public sealed record ProfileNode(
    long FindingId,
    string Site,
    string Username,
    string ProfileUrl,
    ProfileMetadata Meta,
    string? AvatarSha256,
    ulong? AvatarHash);

public enum SignalKind
{
    /// <summary>Um perfil tem link para o outro.</summary>
    CrossLink,
    /// <summary>Os dois perfis apontam para o mesmo link externo (site pessoal, outra rede).</summary>
    SharedLink,
    SameAvatar,
    SameName,
    SimilarBio,
    SameLocation,
    /// <summary>Os dois perfis publicam o mesmo e-mail.</summary>
    SameEmail,
}

public sealed record Signal(SignalKind Kind, long A, long B, double Weight, string Detail);

public enum Confidence
{
    /// <summary>Nenhum sinal em comum com outra conta. Pode ser outra pessoa com o mesmo username.</summary>
    None,
    /// <summary>Algum sinal fraco liga a conta a uma identidade.</summary>
    Possible,
    /// <summary>Sinais fortes ligam a conta a outras.</summary>
    High,
}

public sealed record Identity(int Number, string Label, IReadOnlyList<long> Members, IReadOnlyList<long> Possible);

public sealed record CorrelationResult(
    IReadOnlyList<Signal> Signals,
    IReadOnlyList<Identity> Identities,
    IReadOnlyDictionary<long, Confidence> Confidence,
    IReadOnlyDictionary<long, int> IdentityOf)
{
    public static readonly CorrelationResult Empty = new([], [], new Dictionary<long, Confidence>(), new Dictionary<long, int>());
}

/// <summary>
/// Compara as contas encontradas duas a duas e agrupa as que provavelmente são da mesma pessoa.
/// O username nunca conta como sinal: é justamente o que todas têm em comum.
/// </summary>
public static class Correlator
{
    public const double IdentityThreshold = 0.75;
    public const double PossibleThreshold = 0.4;
    public const int AvatarMaxDistance = 6;

    public static string KindText(this SignalKind kind) => kind switch
    {
        SignalKind.CrossLink => "link entre perfis",
        SignalKind.SharedLink => "mesmo link externo",
        SignalKind.SameAvatar => "mesma foto",
        SignalKind.SameName => "mesmo nome",
        SignalKind.SimilarBio => "bio parecida",
        SignalKind.SameEmail => "mesmo e-mail",
        _ => "mesma localização",
    };

    public static CorrelationResult Correlate(IReadOnlyList<ProfileNode> nodes)
    {
        var signals = new List<Signal>();
        var prepared = nodes.Select(n => new Prepared(n)).ToList();

        for (var i = 0; i < prepared.Count; i++)
            for (var j = i + 1; j < prepared.Count; j++)
                signals.AddRange(Compare(prepared[i], prepared[j]));

        // Peso combinado por par: 1 - Π(1 - p).
        var pairWeight = signals
            .GroupBy(s => (Math.Min(s.A, s.B), Math.Max(s.A, s.B)))
            .ToDictionary(g => g.Key, g => 1 - g.Aggregate(1.0, (acc, s) => acc * (1 - s.Weight)));

        // Identidades: componentes ligados por pares fortes.
        var parent = nodes.ToDictionary(n => n.FindingId, n => n.FindingId);
        long Find(long x) => parent[x] == x ? x : parent[x] = Find(parent[x]);
        foreach (var ((a, b), w) in pairWeight)
            if (w >= IdentityThreshold) parent[Find(a)] = Find(b);

        var groups = nodes.GroupBy(n => Find(n.FindingId))
            .Where(g => g.Count() >= 2)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Min(n => n.Site), StringComparer.OrdinalIgnoreCase)
            .ToList();

        var identityOf = new Dictionary<long, int>();
        var confidence = nodes.ToDictionary(n => n.FindingId, _ => Osint.Confidence.None);
        var identities = new List<Identity>();
        for (var k = 0; k < groups.Count; k++)
        {
            var number = k + 1;
            foreach (var n in groups[k])
            {
                identityOf[n.FindingId] = number;
                confidence[n.FindingId] = Osint.Confidence.High;
            }
        }

        // Contas soltas com algum sinal razoável para uma identidade viram "possíveis".
        var possible = new Dictionary<int, List<long>>();
        foreach (var n in nodes.Where(n => !identityOf.ContainsKey(n.FindingId)))
        {
            var best = pairWeight
                .Where(p => (p.Key.Item1 == n.FindingId || p.Key.Item2 == n.FindingId) && p.Value >= PossibleThreshold)
                .Select(p => (Other: p.Key.Item1 == n.FindingId ? p.Key.Item2 : p.Key.Item1, p.Value))
                .Where(p => confidence[p.Other] == Osint.Confidence.High)
                .OrderByDescending(p => p.Value)
                .FirstOrDefault();
            if (best.Other == 0 && best.Value == 0) continue;
            var number = identityOf[best.Other];
            identityOf[n.FindingId] = number;
            confidence[n.FindingId] = Osint.Confidence.Possible;
            (possible.TryGetValue(number, out var list) ? list : possible[number] = []).Add(n.FindingId);
        }

        for (var k = 0; k < groups.Count; k++)
        {
            var members = groups[k].Select(n => n.FindingId).ToList();
            var label = groups[k].Select(n => n.Meta.DisplayName).Where(s => s is not null)
                .GroupBy(s => s!, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count()).Select(g => g.Key).FirstOrDefault()
                ?? $"{members.Count} contas ligadas";
            identities.Add(new Identity(k + 1, label, members, possible.GetValueOrDefault(k + 1) ?? []));
        }

        return new CorrelationResult(signals, identities, confidence, identityOf);
    }

    private static IEnumerable<Signal> Compare(Prepared a, Prepared b)
    {
        var idA = a.Node.FindingId;
        var idB = b.Node.FindingId;

        // Link de um perfil para o outro.
        if (Links(a, b) is { } ab) yield return new Signal(SignalKind.CrossLink, idA, idB, 1.0, $"{a.Node.Site} aponta para {b.Node.Site}: {ab}");
        else if (Links(b, a) is { } ba) yield return new Signal(SignalKind.CrossLink, idB, idA, 1.0, $"{b.Node.Site} aponta para {a.Node.Site}: {ba}");

        // Mesmo link externo.
        var shared = a.LinkKeys.Intersect(b.LinkKeys).FirstOrDefault();
        if (shared is not null) yield return new Signal(SignalKind.SharedLink, idA, idB, 0.9, shared);

        // Mesmo e-mail publicado.
        var email = a.Node.Meta.Emails.Intersect(b.Node.Meta.Emails, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        if (email is not null) yield return new Signal(SignalKind.SameEmail, idA, idB, 1.0, email);

        // Mesma foto.
        if (a.Node.AvatarSha256 is { } sa && sa == b.Node.AvatarSha256)
            yield return new Signal(SignalKind.SameAvatar, idA, idB, 0.9, "arquivo idêntico");
        else if (a.Node.AvatarHash is { } ha && b.Node.AvatarHash is { } hb && UsefulHash(ha) && UsefulHash(hb))
        {
            var distance = BitOperations.PopCount(ha ^ hb);
            if (distance <= AvatarMaxDistance)
                yield return new Signal(SignalKind.SameAvatar, idA, idB, 0.8, $"imagens parecidas (distância {distance} de 64)");
        }

        // Mesmo nome (sem contar o username).
        if (a.NameTokens.Count > 0 && b.NameTokens.Count > 0)
        {
            var jaccard = Jaccard(a.NameTokens, b.NameTokens);
            var letters = a.NameTokens.Sum(t => t.Length);
            if (jaccard >= 0.999 && letters >= 4)
                yield return new Signal(SignalKind.SameName, idA, idB, 0.6, a.Node.Meta.DisplayName!);
            else if (jaccard >= 0.66 && a.NameTokens.Count >= 2 && b.NameTokens.Count >= 2)
                yield return new Signal(SignalKind.SameName, idA, idB, 0.45, $"{a.Node.Meta.DisplayName} / {b.Node.Meta.DisplayName}");
        }

        // Bio.
        if (a.BioTokens.Count >= 4 && b.BioTokens.Count >= 4)
        {
            var jaccard = Jaccard(a.BioTokens, b.BioTokens);
            if (jaccard >= 0.9) yield return new Signal(SignalKind.SimilarBio, idA, idB, 0.7, "bio igual");
            else if (jaccard >= 0.5) yield return new Signal(SignalKind.SimilarBio, idA, idB, 0.4, $"bio {jaccard:P0} parecida");
        }

        // Localização.
        if (a.LocationKey is { Length: >= 3 } la && la == b.LocationKey)
            yield return new Signal(SignalKind.SameLocation, idA, idB, 0.2, a.Node.Meta.Location!);
    }

    /// <summary>Hashes de imagens lisas (tudo igual) não distinguem nada.</summary>
    private static bool UsefulHash(ulong h) => BitOperations.PopCount(h) is > 4 and < 60;

    private static string? Links(Prepared from, Prepared to)
    {
        if (to.ProfileKey is null || !Uri.TryCreate(to.Node.ProfileUrl, UriKind.Absolute, out var toUri)) return null;
        var toHost = MetadataExtractor.HostOf(toUri);
        var user = to.Node.Username.ToLowerInvariant();
        foreach (var link in from.Node.Meta.Links)
        {
            var key = MetadataExtractor.NormalizeUrl(link);
            if (key is null || !Uri.TryCreate(link, UriKind.Absolute, out var uri)) continue;
            if (key == to.ProfileKey) return link;
            var host = MetadataExtractor.HostOf(uri);
            if (host == toHost && uri.AbsolutePath.ToLowerInvariant().Split('/').Contains(user)) return link;
            if (host == $"{user}.{toHost}") return link;
        }
        return null;
    }

    private static double Jaccard(HashSet<string> a, HashSet<string> b)
    {
        var inter = a.Count(b.Contains);
        return inter / (double)(a.Count + b.Count - inter);
    }

    private static readonly HashSet<string> StopWords =
    [
        "the", "and", "for", "with", "from", "this", "that", "are", "you", "your", "our", "has", "have", "who", "his", "her", "their",
        "about", "user", "profile", "follow", "followers", "following", "posts", "member", "since", "joined", "view", "see", "more",
        "uma", "com", "para", "que", "dos", "das", "nos", "nas", "por", "seu", "sua", "perfil", "sobre", "membro", "desde",
    ];

    private sealed class Prepared
    {
        public Prepared(ProfileNode node)
        {
            Node = node;
            var userTokens = new HashSet<string>(Tokens(node.Username)) { Compact(node.Username) };
            foreach (var p in VariantGenerator.SplitParts(node.Username)) userTokens.Add(p);

            NameTokens = Tokens(node.Meta.DisplayName).Where(t => !userTokens.Contains(t)).ToHashSet();
            if (NameTokens.Count > 0 && Compact(node.Meta.DisplayName!) == Compact(node.Username)) NameTokens.Clear();

            BioTokens = Tokens(node.Meta.Bio).Where(t => t.Length >= 3 && !StopWords.Contains(t) && !userTokens.Contains(t)).ToHashSet();
            LocationKey = node.Meta.Location is null ? null : string.Join(' ', Tokens(node.Meta.Location));
            LinkKeys = node.Meta.Links.Select(MetadataExtractor.NormalizeUrl).OfType<string>().ToHashSet();
            ProfileKey = MetadataExtractor.NormalizeUrl(node.ProfileUrl);
        }

        public ProfileNode Node { get; }
        public HashSet<string> NameTokens { get; }
        public HashSet<string> BioTokens { get; }
        public string? LocationKey { get; }
        public HashSet<string> LinkKeys { get; }
        public string? ProfileKey { get; }
    }

    internal static List<string> Tokens(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return [];
        var sb = new StringBuilder();
        foreach (var c in text.Normalize(NormalizationForm.FormD))
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark) continue;
            sb.Append(char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : ' ');
        }
        return sb.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
    }

    private static string Compact(string s) => string.Concat(Tokens(s));
}
