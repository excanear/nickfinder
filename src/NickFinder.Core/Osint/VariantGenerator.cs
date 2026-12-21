using System.Text.RegularExpressions;

namespace NickFinder.Core.Osint;

public sealed record VariantOptions
{
    /// <summary>Troca separadores entre partes do nome: joao.silva, joao_silva, joao-silva, joaosilva.</summary>
    public bool Separators { get; init; } = true;
    /// <summary>Troca letras por números parecidos (a→4, e→3, i→1, o→0, s→5).</summary>
    public bool Leet { get; init; }
    /// <summary>Sufixos numéricos comuns (1, 01, 123, anos), separados por vírgula.</summary>
    public string Suffixes { get; init; } = "";
    public int Max { get; init; } = 60;
}

/// <summary>Gera variações plausíveis de um username, como as pessoas costumam criar.</summary>
public static partial class VariantGenerator
{
    private static readonly char[] SeparatorChars = ['.', '_', '-'];

    public static List<string> Generate(IEnumerable<string> usernames, VariantOptions options)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string s)
        {
            s = s.Trim();
            if (s.Length >= 2 && result.Count < options.Max && seen.Add(s)) result.Add(s);
        }

        var bases = usernames.Select(u => u.Trim()).Where(u => u.Length > 0).ToList();
        foreach (var b in bases) Add(b);

        var expanded = new List<string>(bases);
        if (options.Separators)
        {
            foreach (var b in bases)
            {
                var parts = SplitParts(b);
                if (parts.Count < 2) continue;
                foreach (var sep in new[] { "", ".", "_", "-" })
                {
                    var v = string.Join(sep, parts);
                    Add(v);
                    expanded.Add(v);
                }
            }
        }

        if (options.Leet)
        {
            foreach (var b in expanded.ToList())
            {
                var v = Leet(b);
                if (!v.Equals(b, StringComparison.OrdinalIgnoreCase))
                {
                    Add(v);
                    expanded.Add(v);
                }
            }
        }

        var suffixes = options.Suffixes.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var b in expanded.ToList())
            foreach (var suffix in suffixes)
                Add(b + suffix);

        return result;
    }

    /// <summary>Separa "joao.silva", "joao_silva" e "JoaoSilva" em ["joao", "silva"].</summary>
    internal static List<string> SplitParts(string name)
    {
        var parts = name.Split(SeparatorChars, StringSplitOptions.RemoveEmptyEntries).ToList();
        if (parts.Count == 1)
            parts = CamelSplit().Split(name).Where(p => p.Length > 0).ToList();
        return parts.Select(p => p.ToLowerInvariant()).ToList();
    }

    private static string Leet(string s) => new(s.Select(c => char.ToLowerInvariant(c) switch
    {
        'a' => '4',
        'e' => '3',
        'i' => '1',
        'o' => '0',
        's' => '5',
        _ => c,
    }).ToArray());

    [GeneratedRegex("(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9])")]
    private static partial Regex CamelSplit();
}
