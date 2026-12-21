namespace NickFinder.Core.Names;

/// <summary>Conjuntos de caracteres aceitos em nicks do Minecraft (a-z, 0-9, _).</summary>
public static class Charsets
{
    public const string Letters = "abcdefghijklmnopqrstuvwxyz";
    public const string Vowels = "aeiou";
    public const string Consonants = "bcdfghjklmnpqrstvwxyz";
    public const string Digits = "0123456789";
    public const string Underscore = "_";
    public const string All = Letters + Digits + Underscore;

    public static bool IsValidChar(char c) =>
        c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_';

    public static bool IsValidName(string name) =>
        name.Length is >= 3 and <= 16 && name.All(c => IsValidChar(char.ToLowerInvariant(c)));

    public static string Build(bool letters, bool digits, bool underscore) =>
        (letters ? Letters : "") + (digits ? Digits : "") + (underscore ? Underscore : "");
}
