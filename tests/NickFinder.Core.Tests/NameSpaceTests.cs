using NickFinder.Core.Mojang;
using NickFinder.Core.Names;
using NickFinder.Core.Storage;

namespace NickFinder.Core.Tests;

public class NameSpaceTests
{
    [Theory]
    [InlineData(3, 50_653L)]
    [InlineData(4, 1_874_161L)]
    [InlineData(5, 69_343_957L)]
    [InlineData(6, 2_565_726_409L)]
    public void Full_charset_counts_match_37_to_the_n(int length, long expected)
    {
        Assert.Equal(expected, NameSources.Count(new ScanSpec { Length = length }));
    }

    [Fact]
    public void Sequential_order_is_letters_then_digits_then_underscore()
    {
        var space = NameSpace.FromSpec(new ScanSpec { Length = 3 });
        Assert.Equal("aaa", space.GetName(0));
        Assert.Equal("aab", space.GetName(1));
        Assert.Equal("aa_", space.GetName(36));
        Assert.Equal("ab" + "a", space.GetName(37));
        Assert.Equal("___", space.GetName(space.Total - 1));
    }

    [Fact]
    public void Letters_only_filter()
    {
        var spec = new ScanSpec { Length = 5, Digits = false, Underscore = false };
        Assert.Equal(11_881_376L, NameSources.Count(spec));
    }

    [Fact]
    public void Pattern_prefix_and_suffix()
    {
        var spec = new ScanSpec { Length = 5, Pattern = "CVCVC" };
        Assert.Equal(21L * 5 * 21 * 5 * 21, NameSources.Count(spec));

        var space = NameSpace.FromSpec(new ScanSpec { Length = 4, Prefix = "x", Suffix = "z" });
        Assert.Equal(37L * 37, space.Total);
        Assert.Equal("xaaz", space.GetName(0));
        Assert.True(space.Contains("x1_z"));
        Assert.False(space.Contains("a12z"));
    }

    [Theory]
    [InlineData("CV")]
    [InlineData("CVX")]
    public void Invalid_patterns_throw(string pattern)
    {
        Assert.Throws<SpecException>(() => NameSources.Count(new ScanSpec { Length = 3, Pattern = pattern }));
    }

    [Fact]
    public void Shuffled_source_is_a_permutation()
    {
        var spec = new ScanSpec { Length = 3, Mode = ScanMode.Shuffled };
        var source = NameSources.Create(spec, 12345);
        var seen = new HashSet<string>();
        for (long i = 0; i < source.Total; i++) Assert.True(seen.Add(source.GetName(i)));
        Assert.Equal(50_653, seen.Count);

        // Mesma semente, mesma ordem (necessário para retomar).
        var again = NameSources.Create(spec, 12345);
        Assert.Equal(source.GetName(777), again.GetName(777));
    }

    [Fact]
    public void Word_list_is_filtered_by_length_charset_and_accents()
    {
        var path = Path.GetTempFileName();
        File.WriteAllLines(path, ["Pedra", "pedra", "café", "ab", "olá!", "tigre lobos", "a_b_c"]);
        try
        {
            var source = NameSources.Create(new ScanSpec { Length = 5, Mode = ScanMode.WordList, WordListPath = path }, 1);
            var words = Enumerable.Range(0, (int)source.Total).Select(i => source.GetName(i)).ToList();
            Assert.Equal(["pedra", "tigre", "lobos", "a_b_c"], words);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Database_roundtrip_and_stats()
    {
        var path = Path.Combine(Path.GetTempPath(), $"nf-test-{Guid.NewGuid():N}.db");
        var db = new NickDatabase(path);
        db.SaveResults([("abc", NameStatus.Taken), ("xq_", NameStatus.ProbablyAvailable), ("zzz", NameStatus.Available)]);
        db.SetFavorite("xq_", true);

        var stats = db.GetStats(3);
        Assert.Equal(2, stats.Free);
        Assert.Equal(1, stats.Taken);
        Assert.Equal(3, stats.Checked);

        Assert.Equal(["xq_", "zzz"], db.Query(3, ResultFilter.Free, "", 100).Select(r => r.Name));
        Assert.Equal(["xq_"], db.Query(null, ResultFilter.Favorites, "", 100).Select(r => r.Name));
        Assert.Equal(["xq_"], db.Query(3, ResultFilter.All, "_", 100).Select(r => r.Name));

        var recent = db.GetRecentlyChecked(["abc", "nope"], DateTimeOffset.UtcNow.AddHours(-1));
        Assert.Equal(["abc"], recent);
    }
}
