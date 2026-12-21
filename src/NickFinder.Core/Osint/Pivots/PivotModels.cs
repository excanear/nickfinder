using System.Text.RegularExpressions;

namespace NickFinder.Core.Osint;

public enum PivotKind { Email = 1, Domain = 2, Username = 3 }

public enum Tone { Normal, Good, Warn, Bad }

/// <summary>Uma linha de resultado: rótulo, valor e o tom (ok, atenção, problema).</summary>
public sealed record PivotLine(string Label, string Value, Tone Tone = Tone.Normal, string? Url = null);

public sealed record PivotSection(string Title, IReadOnlyList<PivotLine> Lines, string? Note = null);

/// <summary>Um novo pivô descoberto durante uma investigação.</summary>
public sealed record PivotLead(PivotKind Kind, string Value, string Source);

/// <summary>Uma fonte consultada: URL, código HTTP e o SHA-256 da resposta guardada como evidência.</summary>
public sealed record PivotSource(string Name, string Url, int Status, string? Sha256);

public sealed record PivotReport(
    IReadOnlyList<PivotSection> Sections,
    IReadOnlyList<PivotLead> Leads,
    IReadOnlyList<PivotSource> Sources,
    DateTimeOffset AtUtc);

public sealed record Pivot(
    long Id,
    long CaseId,
    PivotKind Kind,
    string Value,
    string Source,
    DateTimeOffset CreatedAtUtc,
    PivotReport? Report,
    DateTimeOffset? InvestigatedAtUtc);

public static partial class PivotText
{
    public static string ToDisplay(this PivotKind kind) => kind switch
    {
        PivotKind.Email => "E-mail",
        PivotKind.Domain => "Domínio",
        _ => "Username",
    };

    /// <summary>Descobre o tipo do texto digitado: e-mail, domínio ou username.</summary>
    public static (PivotKind Kind, string Value)? Classify(string raw)
    {
        var text = raw.Trim().Trim('<', '>', '"', '\'');
        if (text.Length == 0 || text.Length > 254 || text.Any(char.IsWhiteSpace)) return null;
        if (text.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)) text = text[7..];
        if (text.Contains('@') && !text.StartsWith('@'))
            return Email().IsMatch(text) ? (PivotKind.Email, text.ToLowerInvariant()) : null;
        if (text.Contains("://") && Uri.TryCreate(text, UriKind.Absolute, out var uri))
            text = uri.Host;
        var lower = text.ToLowerInvariant().TrimEnd('.');
        if (lower.StartsWith("www.")) lower = lower[4..];
        if (Domain().IsMatch(lower)) return (PivotKind.Domain, lower);
        var user = text.TrimStart('@');
        return UsernameRx().IsMatch(user) ? (PivotKind.Username, user) : null;
    }

    [GeneratedRegex(@"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$", RegexOptions.IgnoreCase)]
    internal static partial Regex Email();

    [GeneratedRegex(@"^(?=.{4,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")]
    internal static partial Regex Domain();

    [GeneratedRegex(@"^[A-Za-z0-9._\-]{2,40}$")]
    private static partial Regex UsernameRx();
}
