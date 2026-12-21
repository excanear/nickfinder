namespace NickFinder.Core.Names;

/// <summary>Sequência indexada de nomes para varrer. O índice permite pausar e retomar.</summary>
public interface INameSource
{
    long Total { get; }
    string GetName(long index);
}

public static class NameSources
{
    /// <summary>Cria a fonte de nomes de um job. <paramref name="seed"/> define a ordem embaralhada.</summary>
    public static INameSource Create(ScanSpec spec, long seed)
    {
        return spec.Mode switch
        {
            ScanMode.Sequential => new SequentialSource(NameSpace.FromSpec(spec)),
            ScanMode.Shuffled => new ShuffledSource(NameSpace.FromSpec(spec), seed),
            ScanMode.WordList => WordListSource.Load(spec),
            _ => throw new SpecException("Modo de varredura desconhecido."),
        };
    }

    /// <summary>Quantos nomes a configuração vai gerar, sem carregar tudo.</summary>
    public static long Count(ScanSpec spec) => Create(spec, 1).Total;
}

internal sealed class SequentialSource(NameSpace space) : INameSource
{
    public long Total => space.Total;
    public string GetName(long index) => space.GetName(index);
}

/// <summary>
/// Percorre o espaço inteiro em ordem pseudoaleatória sem repetir, usando a permutação
/// afim (a*i + b) mod N com mdc(a, N) = 1. A semente define a ordem, então dá para retomar.
/// </summary>
internal sealed class ShuffledSource : INameSource
{
    private readonly NameSpace _space;
    private readonly long _a, _b;

    public ShuffledSource(NameSpace space, long seed)
    {
        _space = space;
        var rng = new Random(unchecked((int)(seed ^ (seed >> 32))));
        (_a, _b) = PickAffine(space.Total, rng);
    }

    public long Total => _space.Total;

    public string GetName(long index)
    {
        if (index < 0 || index >= Total) throw new ArgumentOutOfRangeException(nameof(index));
        return _space.GetName((long)(((Int128)_a * index + _b) % Total));
    }

    private static (long a, long b) PickAffine(long n, Random rng)
    {
        if (n <= 1) return (1, 0);
        long a;
        do
        {
            a = rng.NextInt64(1, n);
        } while (Gcd(a, n) != 1);
        return (a, rng.NextInt64(0, n));
    }

    private static long Gcd(long a, long b)
    {
        while (b != 0) (a, b) = (b, a % b);
        return a;
    }
}

internal sealed class WordListSource(IReadOnlyList<string> words) : INameSource
{
    public long Total => words.Count;
    public string GetName(long index) => words[(int)index];

    public static WordListSource Load(ScanSpec spec)
    {
        if (string.IsNullOrWhiteSpace(spec.WordListPath) || !File.Exists(spec.WordListPath))
            throw new SpecException("Escolha um arquivo .txt com a lista de palavras.");

        return new WordListSource(Filter(File.ReadLines(spec.WordListPath), spec));
    }

    public static List<string> Filter(IEnumerable<string> lines, ScanSpec spec)
    {
        // Os filtros de caracteres, prefixo, sufixo e padrão também valem para a lista.
        var space = NameSpace.FromSpec(spec with { Mode = ScanMode.Sequential });
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var raw in lines)
        {
            foreach (var token in raw.Split([' ', '\t', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
            {
                var word = RemoveAccents(token.Trim().ToLowerInvariant());
                if (word.Length == spec.Length && space.Contains(word) && seen.Add(word))
                    result.Add(word);
            }
        }
        return result;
    }

    private static string RemoveAccents(string s)
    {
        var normalized = s.Normalize(System.Text.NormalizationForm.FormD);
        var chars = normalized.Where(c =>
            System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.NonSpacingMark);
        return new string(chars.ToArray()).Normalize(System.Text.NormalizationForm.FormC);
    }
}
