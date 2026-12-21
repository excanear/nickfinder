using System.Text.Json;
using Microsoft.Data.Sqlite;
using NickFinder.Core.Mojang;
using NickFinder.Core.Names;

namespace NickFinder.Core.Storage;

public sealed record NickRecord(string Name, NameStatus Status, DateTimeOffset CheckedAt, bool Favorite);

public enum JobState { Idle = 0, Running = 1, Paused = 2, Completed = 3 }

public sealed class ScanJob
{
    public int Length { get; init; }
    public ScanSpec Spec { get; set; } = new();
    public long Seed { get; set; }
    public long Total { get; set; }
    public long NextIndex { get; set; }
    public JobState State { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed record LengthStats(long Free, long Confirmed, long Taken, long Blocked, long Checked);

public enum ResultFilter { Free, All, Taken, Blocked, Favorites }

/// <summary>Banco SQLite local: cache de nomes verificados, favoritos e progresso das varreduras.</summary>
public sealed class NickDatabase
{
    private readonly string _connectionString;

    public NickDatabase(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
        Initialize();
    }

    private SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        return c;
    }

    private void Initialize()
    {
        using var c = Open();
        Exec(c, """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS names (
                name TEXT PRIMARY KEY,
                length INTEGER NOT NULL,
                status INTEGER NOT NULL,
                checked_at INTEGER NOT NULL,
                favorite INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS ix_names_length_status ON names(length, status);
            CREATE INDEX IF NOT EXISTS ix_names_favorite ON names(favorite) WHERE favorite = 1;
            CREATE TABLE IF NOT EXISTS jobs (
                length INTEGER PRIMARY KEY,
                spec TEXT NOT NULL,
                seed INTEGER NOT NULL,
                total INTEGER NOT NULL,
                next_index INTEGER NOT NULL,
                state INTEGER NOT NULL,
                started_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """);
    }

    // ---------- Nomes ----------

    public void SaveResults(IEnumerable<(string Name, NameStatus Status)> results)
    {
        using var c = Open();
        using var tx = c.BeginTransaction();
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO names(name, length, status, checked_at) VALUES ($n, $l, $s, $t)
            ON CONFLICT(name) DO UPDATE SET status = excluded.status, checked_at = excluded.checked_at
            """;
        var pn = cmd.Parameters.Add("$n", SqliteType.Text);
        var pl = cmd.Parameters.Add("$l", SqliteType.Integer);
        var ps = cmd.Parameters.Add("$s", SqliteType.Integer);
        var pt = cmd.Parameters.Add("$t", SqliteType.Integer);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var (name, status) in results)
        {
            pn.Value = name;
            pl.Value = name.Length;
            ps.Value = (int)status;
            pt.Value = now;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    /// <summary>Nomes verificados depois de <paramref name="since"/> (para não consultar de novo).</summary>
    public HashSet<string> GetRecentlyChecked(IReadOnlyCollection<string> names, DateTimeOffset since)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (names.Count == 0) return result;
        using var c = Open();
        using var cmd = c.CreateCommand();
        var ps = names.Select((n, i) => { cmd.Parameters.AddWithValue($"$p{i}", n); return $"$p{i}"; });
        cmd.CommandText = $"SELECT name FROM names WHERE checked_at >= $since AND status <> {(int)NameStatus.Error} AND name IN ({string.Join(',', ps)})";
        cmd.Parameters.AddWithValue("$since", since.ToUnixTimeSeconds());
        using var r = cmd.ExecuteReader();
        while (r.Read()) result.Add(r.GetString(0));
        return result;
    }

    public List<NickRecord> Query(int? length, ResultFilter filter, string search, int limit)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        var where = new List<string>();
        if (length is { } l)
        {
            where.Add("length = $len");
            cmd.Parameters.AddWithValue("$len", l);
        }
        where.Add(filter switch
        {
            ResultFilter.Free => $"status IN ({(int)NameStatus.Available}, {(int)NameStatus.ProbablyAvailable})",
            ResultFilter.Taken => $"status = {(int)NameStatus.Taken}",
            ResultFilter.Blocked => $"status = {(int)NameStatus.Blocked}",
            ResultFilter.Favorites => "favorite = 1",
            _ => "1 = 1",
        });
        if (!string.IsNullOrWhiteSpace(search))
        {
            where.Add("name LIKE $q ESCAPE '\\'");
            var q = search.Trim().ToLowerInvariant().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
            cmd.Parameters.AddWithValue("$q", $"%{q}%");
        }
        cmd.CommandText = $"SELECT name, status, checked_at, favorite FROM names WHERE {string.Join(" AND ", where)} ORDER BY length, name LIMIT $limit";
        cmd.Parameters.AddWithValue("$limit", limit);

        var list = new List<NickRecord>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    public NickRecord? Get(string name)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT name, status, checked_at, favorite FROM names WHERE name = $n";
        cmd.Parameters.AddWithValue("$n", name);
        using var r = cmd.ExecuteReader();
        return r.Read() ? Read(r) : null;
    }

    public void SetFavorite(string name, bool favorite)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO names(name, length, status, checked_at, favorite) VALUES ($n, $l, 0, 0, $f)
            ON CONFLICT(name) DO UPDATE SET favorite = excluded.favorite
            """;
        cmd.Parameters.AddWithValue("$n", name);
        cmd.Parameters.AddWithValue("$l", name.Length);
        cmd.Parameters.AddWithValue("$f", favorite ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public LengthStats GetStats(int length)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"""
            SELECT
              SUM(status IN ({(int)NameStatus.Available}, {(int)NameStatus.ProbablyAvailable})),
              SUM(status = {(int)NameStatus.Available}),
              SUM(status = {(int)NameStatus.Taken}),
              SUM(status = {(int)NameStatus.Blocked}),
              SUM(status <> {(int)NameStatus.Unknown})
            FROM names WHERE length = $l
            """;
        cmd.Parameters.AddWithValue("$l", length);
        using var r = cmd.ExecuteReader();
        r.Read();
        long V(int i) => r.IsDBNull(i) ? 0 : r.GetInt64(i);
        return new LengthStats(V(0), V(1), V(2), V(3), V(4));
    }

    /// <summary>Apaga o cache de nomes verificados, mantendo os favoritos.</summary>
    public void ClearCache()
    {
        using var c = Open();
        Exec(c, $"DELETE FROM names WHERE favorite = 0; UPDATE names SET status = {(int)NameStatus.Unknown}, checked_at = 0; DELETE FROM jobs;");
    }

    // ---------- Jobs ----------

    public ScanJob? GetJob(int length)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT spec, seed, total, next_index, state, started_at, updated_at FROM jobs WHERE length = $l";
        cmd.Parameters.AddWithValue("$l", length);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new ScanJob
        {
            Length = length,
            Spec = JsonSerializer.Deserialize<ScanSpec>(r.GetString(0)) ?? new ScanSpec { Length = length },
            Seed = r.GetInt64(1),
            Total = r.GetInt64(2),
            NextIndex = r.GetInt64(3),
            State = (JobState)r.GetInt32(4),
            StartedAt = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(5)),
            UpdatedAt = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(6)),
        };
    }

    public void SaveJob(ScanJob job)
    {
        job.UpdatedAt = DateTimeOffset.UtcNow;
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO jobs(length, spec, seed, total, next_index, state, started_at, updated_at)
            VALUES ($l, $spec, $seed, $total, $next, $state, $start, $upd)
            ON CONFLICT(length) DO UPDATE SET spec = excluded.spec, seed = excluded.seed, total = excluded.total,
              next_index = excluded.next_index, state = excluded.state, started_at = excluded.started_at, updated_at = excluded.updated_at
            """;
        cmd.Parameters.AddWithValue("$l", job.Length);
        cmd.Parameters.AddWithValue("$spec", JsonSerializer.Serialize(job.Spec));
        cmd.Parameters.AddWithValue("$seed", job.Seed);
        cmd.Parameters.AddWithValue("$total", job.Total);
        cmd.Parameters.AddWithValue("$next", job.NextIndex);
        cmd.Parameters.AddWithValue("$state", (int)job.State);
        cmd.Parameters.AddWithValue("$start", job.StartedAt.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$upd", job.UpdatedAt.ToUnixTimeSeconds());
        cmd.ExecuteNonQuery();
    }

    private static NickRecord Read(SqliteDataReader r) => new(
        r.GetString(0),
        (NameStatus)r.GetInt32(1),
        DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(2)),
        r.GetInt32(3) == 1);

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
