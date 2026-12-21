namespace NickFinder.Core.Names;

/// <summary>
/// Espaço de nomes definido por um conjunto de caracteres permitidos em cada posição.
/// Cada nome tem um índice (base mista), o que permite retomar a varredura de onde parou.
/// </summary>
public sealed class NameSpace
{
    private readonly string[] _positions;

    public NameSpace(IReadOnlyList<string> positions)
    {
        if (positions.Count == 0) throw new ArgumentException("O nome precisa ter pelo menos 1 posição.");
        _positions = positions.Select(p => new string(p.Distinct().OrderBy(Order).ToArray())).ToArray();
        if (_positions.Any(p => p.Length == 0))
            throw new SpecException("Algum caractere do nome ficou sem opções. Revise os filtros.");

        long total = 1;
        foreach (var p in _positions)
        {
            total = checked(total * p.Length);
        }
        Total = total;
    }

    public long Total { get; }
    public int Length => _positions.Length;
    public IReadOnlyList<string> Positions => _positions;

    public string GetName(long index)
    {
        if (index < 0 || index >= Total) throw new ArgumentOutOfRangeException(nameof(index));
        Span<char> buffer = stackalloc char[_positions.Length];
        for (int i = _positions.Length - 1; i >= 0; i--)
        {
            var set = _positions[i];
            buffer[i] = set[(int)(index % set.Length)];
            index /= set.Length;
        }
        return new string(buffer);
    }

    public bool Contains(string name)
    {
        if (name.Length != _positions.Length) return false;
        for (int i = 0; i < name.Length; i++)
        {
            if (!_positions[i].Contains(name[i])) return false;
        }
        return true;
    }

    // Ordem: letras, dígitos, underscore (igual ao alfabeto do Minecraft usado nas listas).
    private static int Order(char c) => Charsets.All.IndexOf(c);

    public static NameSpace FromSpec(ScanSpec spec) => new(BuildPositions(spec));

    public static IReadOnlyList<string> BuildPositions(ScanSpec spec)
    {
        int len = spec.Length;
        if (len is < 3 or > 16) throw new SpecException("O tamanho deve ficar entre 3 e 16 caracteres.");

        var baseSet = Charsets.Build(spec.Letters, spec.Digits, spec.Underscore);
        if (baseSet.Length == 0) throw new SpecException("Escolha pelo menos um tipo de caractere.");

        var positions = Enumerable.Repeat(baseSet, len).ToArray();

        var pattern = (spec.Pattern ?? "").Trim();
        if (pattern.Length > 0)
        {
            if (pattern.Length != len)
                throw new SpecException($"O padrão precisa ter exatamente {len} símbolos (tem {pattern.Length}).");
            for (int i = 0; i < len; i++)
            {
                positions[i] = pattern[i] switch
                {
                    'C' => Charsets.Consonants,
                    'V' => Charsets.Vowels,
                    'L' => Charsets.Letters,
                    'D' => Charsets.Digits,
                    '?' or '*' => baseSet,
                    var c when Charsets.IsValidChar(c) => c.ToString(),
                    var c => throw new SpecException($"Símbolo inválido no padrão: '{c}'. Use C, V, L, D, ? ou um caractere fixo."),
                };
            }
        }

        var prefix = Normalize(spec.Prefix, "prefixo");
        var suffix = Normalize(spec.Suffix, "sufixo");
        if (prefix.Length + suffix.Length > len)
            throw new SpecException("Prefixo e sufixo juntos são maiores que o nome.");

        // Prefixo e sufixo são escolhas explícitas: fixam o caractere mesmo fora dos filtros.
        for (int i = 0; i < prefix.Length; i++)
            positions[i] = prefix[i].ToString();
        for (int i = 0; i < suffix.Length; i++)
            positions[len - suffix.Length + i] = suffix[i].ToString();

        return positions;
    }

    private static string Normalize(string? value, string label)
    {
        var v = (value ?? "").Trim().ToLowerInvariant();
        if (v.Any(c => !Charsets.IsValidChar(c)))
            throw new SpecException($"O {label} só pode ter letras, números e _.");
        return v;
    }
}

public sealed class SpecException(string message) : Exception(message);
