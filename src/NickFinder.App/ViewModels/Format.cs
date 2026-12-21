using System.Globalization;

namespace NickFinder.App.ViewModels;

public static class Format
{
    private static readonly CultureInfo Pt = CultureInfo.GetCultureInfo("pt-BR");

    public static string Number(long n) => n.ToString("N0", Pt);

    public static string Compact(long n) => n switch
    {
        >= 1_000_000_000 => (n / 1_000_000_000d).ToString("0.##", Pt) + " bi",
        >= 1_000_000 => (n / 1_000_000d).ToString("0.##", Pt) + " mi",
        >= 10_000 => (n / 1_000d).ToString("0.#", Pt) + " mil",
        _ => Number(n),
    };

    public static string Duration(TimeSpan? t)
    {
        if (t is not { } d) return "—";
        if (d.TotalDays >= 730) return $"{d.TotalDays / 365:0} anos";
        if (d.TotalDays >= 60) return $"{d.TotalDays / 30:0} meses";
        if (d.TotalDays >= 2) return $"{d.TotalDays:0} dias";
        if (d.TotalHours >= 1) return $"{(int)d.TotalHours} h {d.Minutes:00} min";
        if (d.TotalMinutes >= 1) return $"{(int)d.TotalMinutes} min";
        return $"{Math.Max(1, (int)d.TotalSeconds)} s";
    }
}
