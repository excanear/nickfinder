namespace NickFinder.Core.Osint;

/// <summary>
/// Avalia SPF e DMARC de um domínio: diz se dá para mandar e-mail falso em nome dele
/// e se os provedores vão rejeitar esse e-mail.
/// </summary>
public static class EmailSecurity
{
    public static PivotSection Assess(IReadOnlyList<string> rootTxt, IReadOnlyList<string> dmarcTxt, bool hasMx)
    {
        var lines = new List<PivotLine>();

        // SPF
        var spf = rootTxt.Where(t => t.TrimStart().StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)).ToList();
        Tone spfTone;
        if (spf.Count == 0)
        {
            spfTone = Tone.Bad;
            lines.Add(new PivotLine("SPF", "Ausente. Nenhuma lista de servidores autorizados a enviar e-mail pelo domínio.", Tone.Bad));
        }
        else if (spf.Count > 1)
        {
            spfTone = Tone.Bad;
            lines.Add(new PivotLine("SPF", $"{spf.Count} registros. Mais de um registro SPF é inválido e os provedores o ignoram.", Tone.Bad));
        }
        else
        {
            var record = spf[0].Trim();
            var all = record.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault(t => t.EndsWith("all", StringComparison.OrdinalIgnoreCase))?.ToLowerInvariant();
            (spfTone, var text) = all switch
            {
                "-all" => (Tone.Good, "Rígido (-all): servidores fora da lista devem ser rejeitados."),
                "~all" => (Tone.Warn, "Brando (~all): servidores fora da lista só são marcados como suspeitos."),
                "?all" => (Tone.Bad, "Neutro (?all): não diz nada sobre servidores fora da lista."),
                "+all" or "all" => (Tone.Bad, "Permissivo (+all): qualquer servidor do mundo é autorizado."),
                _ => (Tone.Warn, "Sem regra final (all): o comportamento fica a critério do provedor."),
            };
            lines.Add(new PivotLine("SPF", text, spfTone));
            lines.Add(new PivotLine("Registro SPF", record));
        }

        // DMARC
        var dmarc = dmarcTxt.FirstOrDefault(t => t.TrimStart().StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase))?.Trim();
        string? policy = null;
        if (dmarc is null)
        {
            lines.Add(new PivotLine("DMARC", "Ausente. Provedores não recebem instrução para rejeitar e-mails falsos.", Tone.Bad));
        }
        else
        {
            var tags = dmarc.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(t => t.Split('=', 2)).Where(kv => kv.Length == 2)
                .GroupBy(kv => kv[0].Trim().ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First()[1].Trim());
            policy = tags.GetValueOrDefault("p")?.ToLowerInvariant();
            var (tone, text) = policy switch
            {
                "reject" => (Tone.Good, "p=reject: e-mails que falham na verificação são rejeitados."),
                "quarantine" => (Tone.Good, "p=quarantine: e-mails que falham vão para a quarentena (spam)."),
                "none" => (Tone.Warn, "p=none: só monitora. E-mails falsos ainda são entregues."),
                _ => (Tone.Bad, "Sem política (p) válida: o registro não tem efeito."),
            };
            lines.Add(new PivotLine("DMARC", text, tone));
            if (tags.TryGetValue("pct", out var pct) && int.TryParse(pct, out var p) && p < 100 && policy is "reject" or "quarantine")
                lines.Add(new PivotLine("Cobertura", $"pct={p}: a política vale só para {p}% dos e-mails.", Tone.Warn));
            if (tags.TryGetValue("sp", out var sp))
                lines.Add(new PivotLine("Subdomínios", $"sp={sp}", sp.Equals("none", StringComparison.OrdinalIgnoreCase) ? Tone.Warn : Tone.Normal));
            lines.Add(new PivotLine("Registro DMARC", dmarc));
        }

        // Conclusão
        var spoofable = policy is not ("reject" or "quarantine");
        PivotLine verdict;
        if (!spoofable)
            verdict = new PivotLine("Falsificação de e-mail", "Difícil. A política DMARC manda rejeitar ou isolar e-mails falsos.", Tone.Good);
        else if (spfTone == Tone.Good && dmarc is not null)
            verdict = new PivotLine("Falsificação de e-mail", "Possível. O SPF é rígido, mas sem DMARC aplicado a decisão fica com cada provedor.", Tone.Warn);
        else
            verdict = new PivotLine("Falsificação de e-mail", "Provável. Um e-mail falso usando este domínio tende a ser entregue.", Tone.Bad);
        lines.Insert(0, verdict);

        var note = hasMx
            ? null
            : "O domínio não tem MX (não recebe e-mail). Domínios assim deveriam publicar \"v=spf1 -all\" e DMARC p=reject para não serem usados em golpes.";
        return new PivotSection("Segurança de e-mail", lines, note);
    }
}
