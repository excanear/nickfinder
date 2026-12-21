using System.Net;
using System.Text;
using System.Text.Json;

namespace NickFinder.Core.Osint;

public static class FindingStatusText
{
    public static string ToDisplay(this FindingStatus s) => s switch
    {
        FindingStatus.Found => "Encontrada",
        FindingStatus.NotFound => "Não encontrada",
        FindingStatus.Inconclusive => "Inconclusiva",
        _ => "Erro",
    };
}

/// <summary>Resultado da análise de perfis (v2), usado nos relatórios.</summary>
public sealed record CaseAnalysis(
    IReadOnlyDictionary<long, CaseStore.StoredProfile> Profiles,
    CorrelationResult Correlation,
    CaseGraph Graph);

/// <summary>Relatórios do caso: HTML para leitura, JSON e CSV para outras ferramentas.</summary>
public static class ReportWriter
{
    private static readonly string[] IdentityColors = ["#2346D8", "#12B76A", "#F79009", "#7A5AF8", "#F04438", "#0BA5EC", "#EE46BC", "#667085"];

    public static string IdentityColor(int? identity) =>
        identity is { } i ? IdentityColors[(i - 1) % IdentityColors.Length] : "#98A2B3";

    public static void WriteHtml(string path, InvestigationCase c, IReadOnlyList<Finding> findings, IReadOnlyList<AuditEntry> audit, ChainCheck chain,
        CaseAnalysis? analysis = null, IReadOnlyList<Pivot>? pivots = null)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        static string Utc(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") + " UTC";

        var found = findings.Where(f => f.Status == FindingStatus.Found).OrderBy(f => f.Site).ThenBy(f => f.Username).ToList();
        var inconclusive = findings.Where(f => f.Status == FindingStatus.Inconclusive).OrderBy(f => f.Site).ToList();

        var sb = new StringBuilder();
        sb.Append("""
            <!DOCTYPE html>
            <html lang="pt-BR"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Relatório de investigação</title>
            <style>
            body{font-family:"Segoe UI",system-ui,sans-serif;color:#101828;margin:0;background:#fff;font-size:14px;line-height:1.5}
            main{max-width:1040px;margin:0 auto;padding:48px 40px}
            h1{font-size:26px;margin:0 0 4px;font-weight:600}
            h2{font-size:16px;margin:40px 0 12px;font-weight:600}
            .muted{color:#667085}
            dl{display:grid;grid-template-columns:160px 1fr;gap:6px 16px;margin:24px 0 0}
            dt{color:#667085} dd{margin:0}
            .nums{display:flex;gap:48px;margin:32px 0 0}
            .nums b{display:block;font-size:22px;font-weight:600}
            table{width:100%;border-collapse:collapse;font-size:13px}
            th{text-align:left;font-weight:500;color:#667085;border-bottom:1px solid #e3e6eb;padding:8px 8px 8px 0}
            td{border-bottom:1px solid #f0f1f3;padding:8px 8px 8px 0;vertical-align:top}
            code{font-family:"Cascadia Mono",Consolas,monospace;font-size:12px;word-break:break-all}
            .nw{white-space:nowrap}
            a{color:#2346d8;text-decoration:none}
            .ok{color:#067647}.bad{color:#b42318}
            .t{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:8px;vertical-align:middle}
            .t-Good{background:#12b76a}.t-Warn{background:#f79009}.t-Bad{background:#f04438}.t-Normal{background:transparent}
            h3{font-size:14px;margin:28px 0 6px;font-weight:600}
            h4{font-size:13px;margin:16px 0 4px;font-weight:600;color:#475467}
            .pre{white-space:pre-line}
            footer{margin-top:48px;color:#98a2b3;font-size:12px}
            </style></head><body><main>
            """);

        sb.Append($"<h1>{E(c.Name)}</h1><div class=\"muted\">Relatório gerado em {Utc(DateTimeOffset.UtcNow)}</div>");
        sb.Append("<dl>");
        sb.Append($"<dt>Alvo</dt><dd>{E(c.Target)}</dd>");
        sb.Append($"<dt>Escopo</dt><dd>{E(c.Scope)}</dd>");
        sb.Append($"<dt>Autorização</dt><dd>{E(c.Authorization)}</dd>");
        sb.Append($"<dt>Caso aberto em</dt><dd>{Utc(c.CreatedAtUtc)}</dd>");
        sb.Append($"<dt>Usernames</dt><dd>{E(string.Join(", ", findings.Select(f => f.Username).Distinct()))}</dd>");
        sb.Append("</dl>");

        sb.Append("<div class=\"nums\">");
        sb.Append($"<div><b>{found.Count}</b><span class=\"muted\">contas encontradas</span></div>");
        sb.Append($"<div><b>{inconclusive.Count}</b><span class=\"muted\">inconclusivas</span></div>");
        sb.Append($"<div><b>{findings.Count}</b><span class=\"muted\">verificações</span></div>");
        sb.Append("</div>");

        if (analysis is not null) AppendIdentities(sb, found, analysis, E);

        sb.Append("<h2>Contas encontradas</h2>");
        AppendTable(sb, found, E, Utc);

        if (inconclusive.Count > 0)
        {
            sb.Append("<h2>Inconclusivas</h2><p class=\"muted\">O site respondeu fora do padrão esperado (bloqueio anti-bot ou mudança de layout). Confira manualmente.</p>");
            AppendTable(sb, inconclusive, E, Utc);
        }

        if (pivots is { Count: > 0 }) AppendPivots(sb, pivots, E, Utc);

        sb.Append("<h2>Registro de auditoria</h2>");
        sb.Append(chain.Valid
            ? $"<p class=\"ok\">Cadeia de hashes íntegra ({chain.Entries} entradas).</p>"
            : $"<p class=\"bad\">Cadeia de hashes quebrada na entrada {chain.BrokenAtId}. O registro foi alterado depois de gravado.</p>");
        sb.Append("<table><tr><th>Data</th><th>Ação</th><th>Detalhes</th><th>Hash</th></tr>");
        foreach (var a in audit)
            sb.Append($"<tr><td class=\"nw\">{Utc(a.AtUtc)}</td><td>{E(a.Action)}</td><td>{E(a.Details)}</td><td><code>{E(a.Hash)}</code></td></tr>");
        sb.Append("</table>");

        sb.Append("<footer>Gerado pelo NickFinder. Regras de detecção de sites: projeto WhatsMyName (CC BY-SA 4.0). ");
        sb.Append("Somente dados públicos foram consultados. O SHA-256 de cada achado corresponde ao arquivo de evidência salvo.</footer>");
        sb.Append("</main></body></html>");
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    private static void AppendIdentities(StringBuilder sb, List<Finding> found, CaseAnalysis a, Func<string?, string> e)
    {
        var byId = found.ToDictionary(f => f.Id);
        var corr = a.Correlation;
        sb.Append("<h2>Identidades</h2>");
        sb.Append("<p class=\"muted\">Contas agrupadas por sinais em comum: links entre perfis, mesma foto, mesmo nome, mesma bio ou mesmo link externo. ");
        sb.Append("O username em si não conta como sinal. Agrupamento é indício, não prova: confira os perfis.</p>");
        if (corr.Identities.Count == 0)
            sb.Append("<p class=\"muted\">Nenhuma identidade: as contas não têm sinais fortes em comum.</p>");

        foreach (var identity in corr.Identities)
        {
            var color = IdentityColor(identity.Number);
            sb.Append($"<h3 style=\"font-size:14px;margin:28px 0 8px\"><span style=\"color:{color}\">●</span> Identidade {identity.Number}: {e(identity.Label)}</h3>");
            sb.Append("<table><tr><th>Site</th><th>Username</th><th>Nome no perfil</th><th>Confiança</th><th>Perfil</th></tr>");
            foreach (var id in identity.Members.Concat(identity.Possible))
            {
                if (!byId.TryGetValue(id, out var f)) continue;
                var name = a.Profiles.TryGetValue(id, out var p) ? p.Meta.DisplayName : null;
                var conf = corr.Confidence.GetValueOrDefault(id) == Confidence.High ? "Alta" : "Possível";
                sb.Append($"<tr><td>{e(f.Site)}</td><td>{e(f.Username)}</td><td>{e(name ?? "—")}</td><td>{conf}</td>");
                sb.Append($"<td><a href=\"{e(f.ProfileUrl)}\">{e(f.ProfileUrl)}</a></td></tr>");
            }
            sb.Append("</table>");
            var members = identity.Members.Concat(identity.Possible).ToHashSet();
            var signals = corr.Signals.Where(s => members.Contains(s.A) && members.Contains(s.B)).OrderByDescending(s => s.Weight).Take(40).ToList();
            if (signals.Count > 0)
            {
                sb.Append("<p class=\"muted\" style=\"margin:12px 0 4px\">Sinais</p><ul style=\"margin:0;padding-left:18px;font-size:13px\">");
                foreach (var s in signals)
                    sb.Append($"<li>{e(s.Kind.KindText())}: {e(byId.GetValueOrDefault(s.A)?.Site)} e {e(byId.GetValueOrDefault(s.B)?.Site)}. {e(s.Detail)}</li>");
                sb.Append("</ul>");
            }
        }

        var loose = corr.Confidence.Count(x => x.Value == Confidence.None);
        if (loose > 0)
            sb.Append($"<p class=\"muted\" style=\"margin-top:20px\">{loose} contas sem nenhum sinal em comum com as outras. Podem ser de outras pessoas com o mesmo username.</p>");

        if (a.Graph.Nodes.Count > 0)
        {
            sb.Append("<h2>Grafo</h2>");
            sb.Append(Svg(a.Graph, e));
        }
    }

    /// <summary>O grafo desenhado em SVG, com as posições do layout de forças.</summary>
    private static void AppendPivots(StringBuilder sb, IReadOnlyList<Pivot> pivots, Func<string?, string> e, Func<DateTimeOffset, string> utc)
    {
        sb.Append("<h2>Pivôs</h2>");
        var pending = pivots.Where(p => p.Report is null).ToList();
        foreach (var p in pivots.Where(p => p.Report is not null).OrderBy(p => p.Kind).ThenBy(p => p.Value))
        {
            sb.Append($"<h3>{e(p.Kind.ToDisplay())}: {e(p.Value)}</h3>");
            sb.Append($"<div class=\"muted\">Origem: {e(p.Source)}. Investigado em {utc(p.InvestigatedAtUtc ?? p.Report!.AtUtc)}.</div>");
            foreach (var section in p.Report!.Sections)
            {
                sb.Append($"<h4>{e(section.Title)}</h4>");
                if (section.Lines.Count > 0)
                {
                    sb.Append("<table>");
                    foreach (var l in section.Lines.Take(120))
                        sb.Append($"<tr><td style=\"width:200px\"><span class=\"t t-{l.Tone}\"></span>{e(l.Label)}</td><td class=\"pre\">{e(l.Value)}</td></tr>");
                    if (section.Lines.Count > 120) sb.Append($"<tr><td></td><td class=\"muted\">… mais {section.Lines.Count - 120} linhas no relatório JSON</td></tr>");
                    sb.Append("</table>");
                }
                if (section.Note is not null) sb.Append($"<p class=\"muted\">{e(section.Note)}</p>");
            }
            sb.Append("<p class=\"muted\">Fontes: ");
            sb.Append(string.Join("; ", p.Report.Sources.Select(src =>
                $"{e(src.Name)} (HTTP {src.Status}{(src.Sha256 is null ? "" : $", <code>{e(src.Sha256[..12])}</code>")})")));
            sb.Append("</p>");
        }
        if (pending.Count > 0)
        {
            sb.Append("<h3>Não investigados</h3><table><tr><th>Tipo</th><th>Valor</th><th>Origem</th></tr>");
            foreach (var p in pending)
                sb.Append($"<tr><td>{e(p.Kind.ToDisplay())}</td><td><code>{e(p.Value)}</code></td><td>{e(p.Source)}</td></tr>");
            sb.Append("</table>");
        }
    }

    public static string Svg(CaseGraph g, Func<string?, string> e)
    {
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        var pos = g.Nodes.ToDictionary(n => n.Id);
        var sb = new StringBuilder();
        sb.Append($"<svg viewBox=\"0 0 {CaseGraph.Width} {CaseGraph.Height}\" width=\"100%\" style=\"border:1px solid #e3e6eb;border-radius:8px\" ");
        sb.Append("font-family=\"Segoe UI,system-ui,sans-serif\" font-size=\"11\">");
        foreach (var edge in g.Edges)
        {
            if (!pos.TryGetValue(edge.From, out var a) || !pos.TryGetValue(edge.To, out var b)) continue;
            var dash = edge.Label == "aponta para" ? "" : " stroke-dasharray=\"4 3\"";
            var color = edge.Label == "aponta para" ? "#101828" : "#CDD2DA";
            sb.Append(string.Format(inv, "<line x1=\"{0:F1}\" y1=\"{1:F1}\" x2=\"{2:F1}\" y2=\"{3:F1}\" stroke=\"{4}\" stroke-width=\"1.2\"{5}/>",
                a.X, a.Y, b.X, b.Y, color, dash));
        }
        foreach (var n in g.Nodes)
        {
            if (n.Kind == GraphNodeKind.Account)
                sb.Append(string.Format(inv, "<circle cx=\"{0:F1}\" cy=\"{1:F1}\" r=\"7\" fill=\"{2}\"/>", n.X, n.Y, IdentityColor(n.Identity)));
            else
                sb.Append(string.Format(inv, "<rect x=\"{0:F1}\" y=\"{1:F1}\" width=\"10\" height=\"10\" rx=\"2\" fill=\"#fff\" stroke=\"#475467\"/>", n.X - 5, n.Y - 5));
            var label = n.Label.Length > 34 ? n.Label[..33] + "…" : n.Label;
            var fill = n.Kind == GraphNodeKind.Account ? "#101828" : "#475467";
            sb.Append(string.Format(inv, "<text x=\"{0:F1}\" y=\"{1:F1}\" text-anchor=\"middle\" fill=\"{2}\">{3}</text>", n.X, n.Y + 20, fill, e(label)));
        }
        sb.Append("</svg>");
        return sb.ToString();
    }

    private static void AppendTable(StringBuilder sb, List<Finding> rows, Func<string?, string> e, Func<DateTimeOffset, string> utc)
    {
        if (rows.Count == 0)
        {
            sb.Append("<p class=\"muted\">Nenhuma.</p>");
            return;
        }
        sb.Append("<table><tr><th>Site</th><th>Username</th><th>Perfil</th><th>HTTP</th><th>Verificado em</th><th>SHA-256</th></tr>");
        foreach (var f in rows)
        {
            sb.Append($"<tr><td>{e(f.Site)}</td><td>{e(f.Username)}</td><td><a href=\"{e(f.ProfileUrl)}\">{e(f.ProfileUrl)}</a></td>");
            sb.Append($"<td>{f.HttpCode}</td><td class=\"nw\">{utc(f.CheckedAtUtc)}</td><td><code>{e(f.Sha256)}</code></td></tr>");
        }
        sb.Append("</table>");
    }

    public static void WriteJson(string path, InvestigationCase c, IReadOnlyList<Finding> findings, IReadOnlyList<AuditEntry> audit, ChainCheck chain,
        CaseAnalysis? analysis = null, IReadOnlyList<Pivot>? pivots = null)
    {
        var doc = new
        {
            @case = new { c.Id, c.Name, c.Target, c.Scope, c.Authorization, createdAtUtc = c.CreatedAtUtc },
            generatedAtUtc = DateTimeOffset.UtcNow,
            findings = findings.Select(f => new
            {
                f.Site, f.Category, f.Username, status = f.Status.ToString(), f.HttpCode, f.ProfileUrl, f.CheckUrl,
                f.Sha256, evidenceFile = f.EvidencePath is null ? null : Path.GetFileName(f.EvidencePath), f.Error, checkedAtUtc = f.CheckedAtUtc,
            }),
            profiles = analysis?.Profiles.Values.Select(p => new
            {
                findingId = p.FindingId, displayName = p.Meta.DisplayName, bio = p.Meta.Bio, location = p.Meta.Location,
                avatarUrl = p.Meta.AvatarUrl, avatarSha256 = p.AvatarSha256, avatarDHash = p.AvatarHash?.ToString("x16"), links = p.Meta.Links,
                emails = p.Meta.Emails,
            }),
            identities = analysis?.Correlation.Identities.Select(i => new
            {
                number = i.Number, label = i.Label, members = i.Members, possible = i.Possible,
            }),
            signals = analysis?.Correlation.Signals.Select(sg => new { kind = sg.Kind.ToString(), a = sg.A, b = sg.B, weight = sg.Weight, detail = sg.Detail }),
            graph = analysis is null ? null : new
            {
                nodes = analysis.Graph.Nodes.Select(n => new { n.Id, kind = n.Kind.ToString(), n.Label, n.FindingId, n.Identity, x = Math.Round(n.X, 1), y = Math.Round(n.Y, 1) }),
                edges = analysis.Graph.Edges.Select(ed => new { from = ed.From, to = ed.To, label = ed.Label }),
            },
            pivots = pivots?.Select(p => new
            {
                kind = p.Kind.ToString(), p.Value, p.Source, createdAtUtc = p.CreatedAtUtc, investigatedAtUtc = p.InvestigatedAtUtc,
                report = p.Report is null ? null : new
                {
                    sections = p.Report.Sections.Select(sec => new
                    {
                        sec.Title, sec.Note,
                        lines = sec.Lines.Select(l => new { l.Label, l.Value, tone = l.Tone.ToString(), l.Url }),
                    }),
                    leads = p.Report.Leads.Select(l => new { kind = l.Kind.ToString(), l.Value, l.Source }),
                    sources = p.Report.Sources,
                },
            }),
            audit = new
            {
                valid = chain.Valid,
                brokenAtId = chain.BrokenAtId,
                entries = audit.Select(a => new { a.Id, atUtc = a.AtUtc, a.Action, a.Details, a.PrevHash, a.Hash }),
            },
            source = "NickFinder; site rules: WhatsMyName (CC BY-SA 4.0)",
        };
        File.WriteAllText(path, JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
    }

    public static void WriteCsv(string path, IReadOnlyList<Finding> findings)
    {
        static string Q(string? s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("site;categoria;username;status;http;perfil;sha256;verificado_em_utc;erro\r\n");
        foreach (var f in findings)
        {
            sb.Append(string.Join(';', Q(f.Site), Q(f.Category), Q(f.Username), Q(f.Status.ToDisplay()), f.HttpCode.ToString(),
                Q(f.ProfileUrl), Q(f.Sha256), Q(f.CheckedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss")), Q(f.Error))).Append("\r\n");
        }
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
    }
}
