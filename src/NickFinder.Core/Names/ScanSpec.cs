namespace NickFinder.Core.Names;

public enum ScanMode
{
    /// <summary>Percorre todas as combinações em ordem alfabética.</summary>
    Sequential = 0,
    /// <summary>Percorre todas as combinações em ordem embaralhada (sem repetir).</summary>
    Shuffled = 1,
    /// <summary>Usa uma lista de palavras fornecida pelo usuário.</summary>
    WordList = 2,
}

/// <summary>Descreve o que será varrido: tamanho, caracteres e filtros.</summary>
public sealed record ScanSpec
{
    public int Length { get; init; } = 3;
    public ScanMode Mode { get; init; } = ScanMode.Sequential;
    public bool Letters { get; init; } = true;
    public bool Digits { get; init; } = true;
    public bool Underscore { get; init; } = true;
    public string Prefix { get; init; } = "";
    public string Suffix { get; init; } = "";

    /// <summary>
    /// Padrão por posição. C = consoante, V = vogal, L = letra, D = dígito, ? = qualquer caractere permitido,
    /// letras minúsculas, dígitos e _ = caractere fixo. Vazio = sem padrão.
    /// </summary>
    public string Pattern { get; init; } = "";

    public string WordListPath { get; init; } = "";
}
