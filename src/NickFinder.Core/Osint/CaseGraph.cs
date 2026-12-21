using System.Text;
using System.Xml;

namespace NickFinder.Core.Osint;

public enum GraphNodeKind { Account, Name, Avatar, Link, Email }

public sealed record GraphNode(string Id, GraphNodeKind Kind, string Label, long? FindingId, int? Identity)
{
    public double X { get; set; }
    public double Y { get; set; }
}

public sealed record GraphEdge(string From, string To, string Label);

/// <summary>
/// Grafo do caso: contas e os atributos que elas compartilham (nome, foto, link).
/// Só entram contas com algum sinal; as outras ficariam soltas e só poluiriam o desenho.
/// </summary>
public sealed class CaseGraph
{
    public const double Width = 1000;
    public const double Height = 640;

    public CaseGraph(IReadOnlyList<GraphNode> nodes, IReadOnlyList<GraphEdge> edges)
    {
        Nodes = nodes;
        Edges = edges;
    }

    public IReadOnlyList<GraphNode> Nodes { get; }
    public IReadOnlyList<GraphEdge> Edges { get; }

    public static CaseGraph Build(IReadOnlyList<ProfileNode> profiles, CorrelationResult correlation)
    {
        var strong = correlation.Signals.Where(s => s.Weight >= Correlator.PossibleThreshold).ToList();
        var involved = strong.SelectMany(s => new[] { s.A, s.B }).ToHashSet();
        var byId = profiles.ToDictionary(p => p.FindingId);

        var nodes = new List<GraphNode>();
        var edges = new List<GraphEdge>();
        foreach (var id in involved.Where(byId.ContainsKey).OrderBy(id => byId[id].Site, StringComparer.OrdinalIgnoreCase))
        {
            int? identity = correlation.IdentityOf.TryGetValue(id, out var n) ? n : null;
            nodes.Add(new GraphNode(Account(id), GraphNodeKind.Account, byId[id].Site, id, identity));
        }

        // Atributos compartilhados viram nós próprios, ligados a todas as contas que os têm.
        AddAttributeNodes(strong, SignalKind.SameName, GraphNodeKind.Name, "nome",
            ids => ids.Select(i => byId[i].Meta.DisplayName).OfType<string>().GroupBy(x => x).OrderByDescending(g => g.Count()).First().Key,
            nodes, edges);
        AddAttributeNodes(strong, SignalKind.SameAvatar, GraphNodeKind.Avatar, "foto",
            ids => $"Mesma foto ({ids.Count})", nodes, edges);

        foreach (var group in strong.Where(s => s.Kind == SignalKind.SharedLink).GroupBy(s => s.Detail))
        {
            var id = $"l:{group.Key}";
            nodes.Add(new GraphNode(id, GraphNodeKind.Link, group.Key, null, null));
            foreach (var account in group.SelectMany(s => new[] { s.A, s.B }).Distinct())
                edges.Add(new GraphEdge(Account(account), id, "link"));
        }

        foreach (var group in strong.Where(s => s.Kind == SignalKind.SameEmail).GroupBy(s => s.Detail.ToLowerInvariant()))
        {
            var id = $"e:{group.Key}";
            nodes.Add(new GraphNode(id, GraphNodeKind.Email, group.Key, null, null));
            foreach (var account in group.SelectMany(s => new[] { s.A, s.B }).Distinct())
                edges.Add(new GraphEdge(Account(account), id, "e-mail"));
        }

        foreach (var s in strong)
        {
            switch (s.Kind)
            {
                case SignalKind.CrossLink: edges.Add(new GraphEdge(Account(s.A), Account(s.B), "aponta para")); break;
                case SignalKind.SimilarBio: edges.Add(new GraphEdge(Account(s.A), Account(s.B), "bio")); break;
            }
        }

        var graph = new CaseGraph(nodes, edges);
        ForceLayout.Apply(graph);
        return graph;
    }

    private static void AddAttributeNodes(List<Signal> signals, SignalKind kind, GraphNodeKind nodeKind, string edgeLabel,
        Func<List<long>, string> label, List<GraphNode> nodes, List<GraphEdge> edges)
    {
        var pairs = signals.Where(s => s.Kind == kind).ToList();
        if (pairs.Count == 0) return;
        var parent = new Dictionary<long, long>();
        long Find(long x) => parent.TryGetValue(x, out var p) && p != x ? parent[x] = Find(p) : x;
        foreach (var s in pairs)
        {
            parent.TryAdd(s.A, s.A);
            parent.TryAdd(s.B, s.B);
            parent[Find(s.A)] = Find(s.B);
        }

        var index = 0;
        foreach (var group in parent.Keys.GroupBy(Find).Select(g => g.ToList()))
        {
            // Prefixos distintos do de conta ("a:"): "n:" nome, "f:" foto.
            var id = $"{(nodeKind == GraphNodeKind.Avatar ? "f" : "n")}:{index++}";
            nodes.Add(new GraphNode(id, nodeKind, label(group), null, null));
            foreach (var account in group) edges.Add(new GraphEdge(Account(account), id, edgeLabel));
        }
    }

    private static string Account(long id) => $"a:{id}";

    /// <summary>GraphML, que abre no Gephi, no yEd e em outras ferramentas de análise de grafos.</summary>
    public void WriteGraphMl(string path)
    {
        var settings = new XmlWriterSettings { Indent = true, Encoding = new UTF8Encoding(false) };
        using var w = XmlWriter.Create(path, settings);
        const string ns = "http://graphml.graphdrawing.org/xmlns";
        w.WriteStartElement("graphml", ns);
        foreach (var (id, target, name, type) in new[]
                 {
                     ("label", "node", "label", "string"), ("kind", "node", "kind", "string"), ("identity", "node", "identity", "int"),
                     ("x", "node", "x", "double"), ("y", "node", "y", "double"), ("elabel", "edge", "label", "string"),
                 })
        {
            w.WriteStartElement("key", ns);
            w.WriteAttributeString("id", id);
            w.WriteAttributeString("for", target);
            w.WriteAttributeString("attr.name", name);
            w.WriteAttributeString("attr.type", type);
            w.WriteEndElement();
        }
        w.WriteStartElement("graph", ns);
        w.WriteAttributeString("id", "caso");
        w.WriteAttributeString("edgedefault", "undirected");
        foreach (var n in Nodes)
        {
            w.WriteStartElement("node", ns);
            w.WriteAttributeString("id", n.Id);
            Data(w, ns, "label", n.Label);
            Data(w, ns, "kind", n.Kind.ToString());
            if (n.Identity is { } i) Data(w, ns, "identity", i.ToString());
            Data(w, ns, "x", n.X.ToString("F1", System.Globalization.CultureInfo.InvariantCulture));
            Data(w, ns, "y", n.Y.ToString("F1", System.Globalization.CultureInfo.InvariantCulture));
            w.WriteEndElement();
        }
        var e = 0;
        foreach (var edge in Edges)
        {
            w.WriteStartElement("edge", ns);
            w.WriteAttributeString("id", $"e{e++}");
            w.WriteAttributeString("source", edge.From);
            w.WriteAttributeString("target", edge.To);
            Data(w, ns, "elabel", edge.Label);
            w.WriteEndElement();
        }
        w.WriteEndElement();
        w.WriteEndElement();
    }

    private static void Data(XmlWriter w, string ns, string key, string value)
    {
        w.WriteStartElement("data", ns);
        w.WriteAttributeString("key", key);
        w.WriteString(value);
        w.WriteEndElement();
    }
}

/// <summary>Layout de forças (Fruchterman-Reingold), com semente fixa para o desenho ser sempre o mesmo.</summary>
public static class ForceLayout
{
    public static void Apply(CaseGraph graph, int iterations = 400, int seed = 7)
    {
        var nodes = graph.Nodes;
        if (nodes.Count == 0) return;
        const double margin = 60;
        double w = CaseGraph.Width - 2 * margin, h = CaseGraph.Height - 2 * margin;
        var index = nodes.Select((n, i) => (n.Id, i)).ToDictionary(x => x.Id, x => x.i);
        var rng = new Random(seed);
        var x = nodes.Select(_ => rng.NextDouble() * w).ToArray();
        var y = nodes.Select(_ => rng.NextDouble() * h).ToArray();
        var k = Math.Sqrt(w * h / nodes.Count) * 0.8;
        var edges = graph.Edges.Where(e => index.ContainsKey(e.From) && index.ContainsKey(e.To))
            .Select(e => (index[e.From], index[e.To])).ToArray();

        var temperature = w / 8;
        for (var iter = 0; iter < iterations; iter++)
        {
            var dx = new double[nodes.Count];
            var dy = new double[nodes.Count];
            for (var i = 0; i < nodes.Count; i++)
            {
                for (var j = i + 1; j < nodes.Count; j++)
                {
                    var ox = x[i] - x[j];
                    var oy = y[i] - y[j];
                    var dist = Math.Max(Math.Sqrt(ox * ox + oy * oy), 0.01);
                    var force = k * k / dist;
                    dx[i] += ox / dist * force; dy[i] += oy / dist * force;
                    dx[j] -= ox / dist * force; dy[j] -= oy / dist * force;
                }
                // Leve atração ao centro, para componentes soltos não fugirem.
                dx[i] += (w / 2 - x[i]) * 0.05;
                dy[i] += (h / 2 - y[i]) * 0.05;
            }
            foreach (var (a, b) in edges)
            {
                var ox = x[a] - x[b];
                var oy = y[a] - y[b];
                var dist = Math.Max(Math.Sqrt(ox * ox + oy * oy), 0.01);
                var force = dist * dist / k;
                dx[a] -= ox / dist * force; dy[a] -= oy / dist * force;
                dx[b] += ox / dist * force; dy[b] += oy / dist * force;
            }
            for (var i = 0; i < nodes.Count; i++)
            {
                var len = Math.Max(Math.Sqrt(dx[i] * dx[i] + dy[i] * dy[i]), 0.01);
                x[i] = Math.Clamp(x[i] + dx[i] / len * Math.Min(len, temperature), 0, w);
                y[i] = Math.Clamp(y[i] + dy[i] / len * Math.Min(len, temperature), 0, h);
            }
            temperature = Math.Max(temperature * 0.985, 0.5);
        }

        // Ajusta à área útil.
        double minX = x.Min(), maxX = x.Max(), minY = y.Min(), maxY = y.Max();
        var sx = maxX - minX < 1 ? 0 : w / (maxX - minX);
        var sy = maxY - minY < 1 ? 0 : h / (maxY - minY);
        for (var i = 0; i < nodes.Count; i++)
        {
            nodes[i].X = margin + (sx == 0 ? w / 2 : (x[i] - minX) * sx);
            nodes[i].Y = margin + (sy == 0 ? h / 2 : (y[i] - minY) * sy);
        }
    }
}
