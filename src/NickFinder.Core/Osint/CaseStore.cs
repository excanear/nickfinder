using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace NickFinder.Core.Osint;

public sealed record InvestigationCase(
    long Id,
    string Name,
    string Target,
    string Scope,
    string Authorization,
    DateTimeOffset CreatedAtUtc);

public sealed record Finding(
    long Id,
    long CaseId,
    string Username,
    string Site,
    string Category,
    FindingStatus Status,
    int HttpCode,
    string ProfileUrl,
    string CheckUrl,
    string? Sha256,
    string? EvidencePath,
    string? Error,
    DateTimeOffset CheckedAtUtc);

public sealed record AuditEntry(long Id, long CaseId, DateTimeOffset AtUtc, string Action, string Details, string PrevHash, string Hash);

public sealed record ChainCheck(bool Valid, int Entries, long? BrokenAtId);

/// <summary>
/// Casos de investigação, achados e log de auditoria. O log é encadeado por hash:
/// cada entrada inclui o hash da anterior, então qualquer alteração posterior quebra a cadeia.
/// As respostas dos sites ficam salvas em disco com o SHA-256 no nome do arquivo.
/// </summary>
public sealed class CaseStore
{
    private const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly string _connectionString;
    private readonly object _auditLock = new();

    public CaseStore(string dbPath, string evidenceRoot)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(dbPath))!);
        EvidenceRoot = evidenceRoot;
        _connectionString = new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = true, DefaultTimeout = 30 }.ToString();
        Initialize();
    }

    public string EvidenceRoot { get; }

    private SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        return c;
    }

    private void Initialize()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                target TEXT NOT NULL,
                scope TEXT NOT NULL,
                authorization TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL REFERENCES cases(id),
                username TEXT NOT NULL,
                site TEXT NOT NULL,
                category TEXT NOT NULL,
                status INTEGER NOT NULL,
                http_code INTEGER NOT NULL,
                profile_url TEXT NOT NULL,
                check_url TEXT NOT NULL,
                sha256 TEXT,
                evidence_path TEXT,
                error TEXT,
                checked_at INTEGER NOT NULL,
                UNIQUE(case_id, username, site)
            );
            CREATE INDEX IF NOT EXISTS ix_findings_case ON findings(case_id, status);
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                at INTEGER NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_audit_case ON audit(case_id, id);
            CREATE TABLE IF NOT EXISTS profiles (
                finding_id INTEGER PRIMARY KEY REFERENCES findings(id),
                case_id INTEGER NOT NULL,
                display_name TEXT,
                bio TEXT,
                location TEXT,
                avatar_url TEXT,
                avatar_sha256 TEXT,
                avatar_hash INTEGER,
                avatar_path TEXT,
                links TEXT NOT NULL,
                extracted_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_profiles_case ON profiles(case_id);
            CREATE TABLE IF NOT EXISTS pivots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                kind INTEGER NOT NULL,
                value TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                report TEXT,
                investigated_at INTEGER,
                UNIQUE(case_id, kind, value)
            );
            """;
        cmd.ExecuteNonQuery();

        // Migração da v2: e-mails do perfil.
        using var info = c.CreateCommand();
        info.CommandText = "SELECT count(*) FROM pragma_table_info('profiles') WHERE name = 'emails'";
        if ((long)info.ExecuteScalar()! == 0)
        {
            using var alter = c.CreateCommand();
            alter.CommandText = "ALTER TABLE profiles ADD COLUMN emails TEXT";
            alter.ExecuteNonQuery();
        }
    }

    // ---------- Casos ----------

    public InvestigationCase CreateCase(string name, string target, string scope, string authorization)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Dê um nome ao caso.");
        if (string.IsNullOrWhiteSpace(authorization))
            throw new ArgumentException("Descreva a autorização para esta investigação.");

        var now = DateTimeOffset.UtcNow;
        long id;
        using (var c = Open())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO cases(name, target, scope, authorization, created_at) VALUES ($n, $t, $s, $a, $c);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$n", name.Trim());
            cmd.Parameters.AddWithValue("$t", target.Trim());
            cmd.Parameters.AddWithValue("$s", scope.Trim());
            cmd.Parameters.AddWithValue("$a", authorization.Trim());
            cmd.Parameters.AddWithValue("$c", now.ToUnixTimeMilliseconds());
            id = (long)cmd.ExecuteScalar()!;
        }
        var created = new InvestigationCase(id, name.Trim(), target.Trim(), scope.Trim(), authorization.Trim(), now);
        Audit(id, "caso_criado", $"nome={created.Name}; alvo={created.Target}; escopo={created.Scope}; autorizacao={created.Authorization}");
        return created;
    }

    public List<InvestigationCase> ListCases()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id, name, target, scope, authorization, created_at FROM cases ORDER BY id DESC";
        using var r = cmd.ExecuteReader();
        var list = new List<InvestigationCase>();
        while (r.Read())
            list.Add(new InvestigationCase(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
                DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(5))));
        return list;
    }

    private readonly object _fileLock = new();

    /// <summary>
    /// Grava o arquivo de evidência uma única vez. Como o nome é o SHA-256 do conteúdo,
    /// se ele já existe o conteúdo é o mesmo (respostas idênticas de sites diferentes, a mesma foto).
    /// </summary>
    private void WriteOnce(string path, byte[] bytes)
    {
        lock (_fileLock)
        {
            if (File.Exists(path)) return;
            var temp = path + ".tmp";
            File.WriteAllBytes(temp, bytes);
            File.Move(temp, path);
        }
    }

    // ---------- Achados ----------

    /// <summary>Salva o resultado; a resposta do site vai para a pasta de evidências do caso.</summary>
    public Finding SaveFinding(long caseId, SiteCheckResult result, bool keepEvidence)
    {
        string? evidencePath = null;
        if (keepEvidence && result.Body is { Length: > 0 } body && result.Sha256 is { } sha)
        {
            var dir = Path.Combine(EvidenceRoot, $"caso-{caseId}");
            Directory.CreateDirectory(dir);
            evidencePath = Path.Combine(dir, $"{sha}.bin");
            WriteOnce(evidencePath, body);
        }

        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO findings(case_id, username, site, category, status, http_code, profile_url, check_url, sha256, evidence_path, error, checked_at)
            VALUES ($c, $u, $s, $cat, $st, $h, $p, $cu, $sha, $e, $err, $at)
            ON CONFLICT(case_id, username, site) DO UPDATE SET
              status = excluded.status, http_code = excluded.http_code, sha256 = excluded.sha256,
              evidence_path = excluded.evidence_path, error = excluded.error, checked_at = excluded.checked_at
            RETURNING id
            """;
        cmd.Parameters.AddWithValue("$c", caseId);
        cmd.Parameters.AddWithValue("$u", result.Username);
        cmd.Parameters.AddWithValue("$s", result.Site.Name);
        cmd.Parameters.AddWithValue("$cat", result.Site.Category);
        cmd.Parameters.AddWithValue("$st", (int)result.Status);
        cmd.Parameters.AddWithValue("$h", result.HttpCode);
        cmd.Parameters.AddWithValue("$p", result.ProfileUrl);
        cmd.Parameters.AddWithValue("$cu", result.CheckUrl);
        cmd.Parameters.AddWithValue("$sha", (object?)result.Sha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$e", (object?)evidencePath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$err", (object?)result.Error ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$at", result.CheckedAtUtc.ToUnixTimeMilliseconds());
        var id = (long)cmd.ExecuteScalar()!;

        return new Finding(id, caseId, result.Username, result.Site.Name, result.Site.Category, result.Status, result.HttpCode,
            result.ProfileUrl, result.CheckUrl, result.Sha256, evidencePath, result.Error, result.CheckedAtUtc);
    }

    public List<Finding> GetFindings(long caseId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT id, case_id, username, site, category, status, http_code, profile_url, check_url, sha256, evidence_path, error, checked_at
            FROM findings WHERE case_id = $c ORDER BY status, site, username
            """;
        cmd.Parameters.AddWithValue("$c", caseId);
        using var r = cmd.ExecuteReader();
        var list = new List<Finding>();
        while (r.Read())
        {
            list.Add(new Finding(r.GetInt64(0), r.GetInt64(1), r.GetString(2), r.GetString(3), r.GetString(4), (FindingStatus)r.GetInt32(5),
                r.GetInt32(6), r.GetString(7), r.GetString(8), r.IsDBNull(9) ? null : r.GetString(9), r.IsDBNull(10) ? null : r.GetString(10),
                r.IsDBNull(11) ? null : r.GetString(11), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(12))));
        }
        return list;
    }

    // ---------- Perfis (v2) ----------

    public sealed record StoredProfile(long FindingId, ProfileMetadata Meta, string? AvatarSha256, ulong? AvatarHash, string? AvatarPath);

    /// <summary>Salva a foto do perfil como evidência, com o SHA-256 no nome.</summary>
    public string SaveAvatarEvidence(long caseId, byte[] bytes, string sha256)
    {
        var dir = Path.Combine(EvidenceRoot, $"caso-{caseId}", "fotos");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"{sha256}.bin");
        WriteOnce(path, bytes);
        return path;
    }

    public void SaveProfile(long caseId, StoredProfile p)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO profiles(finding_id, case_id, display_name, bio, location, avatar_url, avatar_sha256, avatar_hash, avatar_path, links, emails, extracted_at)
            VALUES ($f, $c, $n, $b, $l, $au, $as, $ah, $ap, $links, $emails, $at)
            ON CONFLICT(finding_id) DO UPDATE SET
              display_name = excluded.display_name, bio = excluded.bio, location = excluded.location, avatar_url = excluded.avatar_url,
              avatar_sha256 = excluded.avatar_sha256, avatar_hash = excluded.avatar_hash, avatar_path = excluded.avatar_path,
              links = excluded.links, emails = excluded.emails, extracted_at = excluded.extracted_at
            """;
        cmd.Parameters.AddWithValue("$f", p.FindingId);
        cmd.Parameters.AddWithValue("$c", caseId);
        cmd.Parameters.AddWithValue("$n", (object?)p.Meta.DisplayName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$b", (object?)p.Meta.Bio ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$l", (object?)p.Meta.Location ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$au", (object?)p.Meta.AvatarUrl ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$as", (object?)p.AvatarSha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ah", p.AvatarHash is { } h ? unchecked((long)h) : DBNull.Value);
        cmd.Parameters.AddWithValue("$ap", (object?)p.AvatarPath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$links", System.Text.Json.JsonSerializer.Serialize(p.Meta.Links));
        cmd.Parameters.AddWithValue("$emails", System.Text.Json.JsonSerializer.Serialize(p.Meta.Emails));
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        cmd.ExecuteNonQuery();
    }

    public Dictionary<long, StoredProfile> GetProfiles(long caseId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT finding_id, display_name, bio, location, avatar_url, avatar_sha256, avatar_hash, avatar_path, links, emails
            FROM profiles WHERE case_id = $c
            """;
        cmd.Parameters.AddWithValue("$c", caseId);
        using var r = cmd.ExecuteReader();
        var result = new Dictionary<long, StoredProfile>();
        while (r.Read())
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            var links = System.Text.Json.JsonSerializer.Deserialize<List<string>>(r.GetString(8)) ?? [];
            var emails = r.IsDBNull(9) ? [] : System.Text.Json.JsonSerializer.Deserialize<List<string>>(r.GetString(9)) ?? [];
            var meta = new ProfileMetadata(S(1), S(2), S(3), S(4), links) { Emails = emails };
            ulong? hash = r.IsDBNull(6) ? null : unchecked((ulong)r.GetInt64(6));
            result[r.GetInt64(0)] = new StoredProfile(r.GetInt64(0), meta, S(5), hash, S(7));
        }
        return result;
    }

    /// <summary>Contas encontradas com os dados de perfil, prontas para a correlação.</summary>
    public List<ProfileNode> GetProfileNodes(long caseId)
    {
        var profiles = GetProfiles(caseId);
        return GetFindings(caseId)
            .Where(f => f.Status == FindingStatus.Found)
            .Select(f => profiles.TryGetValue(f.Id, out var p)
                ? new ProfileNode(f.Id, f.Site, f.Username, f.ProfileUrl, p.Meta, p.AvatarSha256, p.AvatarHash)
                : new ProfileNode(f.Id, f.Site, f.Username, f.ProfileUrl, ProfileMetadata.Empty, null, null))
            .ToList();
    }

    // ---------- Pivôs (v3) ----------

    /// <summary>Registra um pivô sugerido ou adicionado. Se já existir, devolve o existente.</summary>
    public Pivot AddPivot(long caseId, PivotKind kind, string value, string source)
    {
        using var c = Open();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO pivots(case_id, kind, value, source, created_at) VALUES ($c, $k, $v, $s, $at)
                ON CONFLICT(case_id, kind, value) DO NOTHING
                """;
            cmd.Parameters.AddWithValue("$c", caseId);
            cmd.Parameters.AddWithValue("$k", (int)kind);
            cmd.Parameters.AddWithValue("$v", value);
            cmd.Parameters.AddWithValue("$s", source);
            cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            cmd.ExecuteNonQuery();
        }
        return GetPivots(caseId).First(p => p.Kind == kind && p.Value == value);
    }

    public List<Pivot> GetPivots(long caseId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id, kind, value, source, created_at, report, investigated_at FROM pivots WHERE case_id = $c ORDER BY kind, value";
        cmd.Parameters.AddWithValue("$c", caseId);
        using var r = cmd.ExecuteReader();
        var list = new List<Pivot>();
        while (r.Read())
        {
            var report = r.IsDBNull(5) ? null : System.Text.Json.JsonSerializer.Deserialize<PivotReport>(r.GetString(5));
            list.Add(new Pivot(r.GetInt64(0), caseId, (PivotKind)r.GetInt32(1), r.GetString(2), r.GetString(3),
                DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(4)), report,
                r.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(6))));
        }
        return list;
    }

    public void SavePivotReport(long pivotId, PivotReport report)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE pivots SET report = $r, investigated_at = $at WHERE id = $id";
        cmd.Parameters.AddWithValue("$r", System.Text.Json.JsonSerializer.Serialize(report));
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$id", pivotId);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Guarda uma resposta bruta de pivô (DNS, RDAP, certificados...) como evidência.</summary>
    public string SavePivotEvidence(long caseId, byte[] bytes, string sha256)
    {
        var dir = Path.Combine(EvidenceRoot, $"caso-{caseId}", "pivos");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"{sha256}.bin");
        WriteOnce(path, bytes);
        return path;
    }

    // ---------- Auditoria ----------

    public AuditEntry Audit(long caseId, string action, string details)
    {
        lock (_auditLock)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            string prev;
            using (var q = c.CreateCommand())
            {
                q.Transaction = tx;
                q.CommandText = "SELECT hash FROM audit WHERE case_id = $c ORDER BY id DESC LIMIT 1";
                q.Parameters.AddWithValue("$c", caseId);
                prev = q.ExecuteScalar() as string ?? Genesis;
            }

            var at = DateTimeOffset.UtcNow;
            var hash = ComputeHash(prev, caseId, at, action, details);
            long id;
            using (var cmd = c.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO audit(case_id, at, action, details, prev_hash, hash) VALUES ($c, $at, $a, $d, $p, $h);
                    SELECT last_insert_rowid();
                    """;
                cmd.Parameters.AddWithValue("$c", caseId);
                cmd.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
                cmd.Parameters.AddWithValue("$a", action);
                cmd.Parameters.AddWithValue("$d", details);
                cmd.Parameters.AddWithValue("$p", prev);
                cmd.Parameters.AddWithValue("$h", hash);
                id = (long)cmd.ExecuteScalar()!;
            }
            tx.Commit();
            return new AuditEntry(id, caseId, at, action, details, prev, hash);
        }
    }

    public List<AuditEntry> GetAudit(long caseId)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id, case_id, at, action, details, prev_hash, hash FROM audit WHERE case_id = $c ORDER BY id";
        cmd.Parameters.AddWithValue("$c", caseId);
        using var r = cmd.ExecuteReader();
        var list = new List<AuditEntry>();
        while (r.Read())
            list.Add(new AuditEntry(r.GetInt64(0), r.GetInt64(1), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(2)),
                r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6)));
        return list;
    }

    /// <summary>Recalcula a cadeia inteira e diz onde ela quebra, se quebrar.</summary>
    public ChainCheck VerifyChain(long caseId)
    {
        var entries = GetAudit(caseId);
        var prev = Genesis;
        foreach (var e in entries)
        {
            if (e.PrevHash != prev || ComputeHash(prev, e.CaseId, e.AtUtc, e.Action, e.Details) != e.Hash)
                return new ChainCheck(false, entries.Count, e.Id);
            prev = e.Hash;
        }
        return new ChainCheck(true, entries.Count, null);
    }

    private static string ComputeHash(string prev, long caseId, DateTimeOffset at, string action, string details)
    {
        var payload = $"{prev}|{caseId}|{at.ToUnixTimeMilliseconds()}|{action}|{details}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
    }
}
