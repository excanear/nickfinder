using System.Text;
using System.Xml.Linq;
using NickFinder.Core.Osint;

namespace NickFinder.Core.Tests;

public class CorrelationTests
{
    private static ProfileMetadata Html(string html, string url = "https://github.com/torvalds", string site = "GitHub", string user = "torvalds") =>
        MetadataExtractor.Extract(Encoding.UTF8.GetBytes(html), url, site, user);

    [Fact]
    public void Extracts_open_graph_and_rel_me()
    {
        var meta = Html("""
            <html><head>
            <title>torvalds (Linus Torvalds) · GitHub</title>
            <meta property="og:title" content="torvalds (Linus Torvalds) · GitHub">
            <meta property="og:description" content="Kernel hacker. Lives in Portland &amp; writes C.">
            <meta property="og:image" content="https://avatars.githubusercontent.com/u/1024025?v=4">
            </head><body>
            <a href="/about">About</a>
            <a rel="nofollow me" href="https://mastodon.social/@torvalds">Mastodon</a>
            <a href="https://github.com/settings">settings</a>
            </body></html>
            """);
        Assert.Equal("Linus Torvalds", meta.DisplayName);
        Assert.Equal("Kernel hacker. Lives in Portland & writes C.", meta.Bio);
        Assert.Equal("https://avatars.githubusercontent.com/u/1024025?v=4", meta.AvatarUrl);
        Assert.Equal(["https://mastodon.social/@torvalds"], meta.Links);
    }

    [Fact]
    public void Generic_site_image_and_title_are_ignored()
    {
        var meta = Html("""
            <meta property="og:title" content="torvalds - Bandlab">
            <meta property="og:image" content="https://cdn.bandlab.com/assets/og-image-logo.png">
            """, "https://www.bandlab.com/torvalds", "Bandlab");
        Assert.Null(meta.DisplayName);
        Assert.Null(meta.AvatarUrl);
    }

    [Fact]
    public void Extracts_from_json_api_and_json_ld()
    {
        var api = MetadataExtractor.Extract(Encoding.UTF8.GetBytes("""
            {"login":"torvalds","name":"Linus Torvalds","bio":null,"location":"Portland, OR","blog":"https://kernel.org",
             "avatar_url":"https://avatars.githubusercontent.com/u/1024025?v=4","html_url":"https://github.com/torvalds"}
            """), "https://api.github.com/users/torvalds", "GitHub", "torvalds");
        Assert.Equal("Linus Torvalds", api.DisplayName);
        Assert.Equal("Portland, OR", api.Location);
        Assert.Contains("https://kernel.org/", api.Links);
        Assert.DoesNotContain(api.Links, l => l.Contains("github.com"));

        var ld = Html("""
            <script type="application/ld+json">{"@type":"Person","name":"Ana Souza","sameAs":["https://twitter.com/anasouza"]}</script>
            """, "https://example.org/u/anasouza", "Example", "anasouza");
        Assert.Equal("Ana Souza", ld.DisplayName);
        Assert.Equal(["https://twitter.com/anasouza"], ld.Links);
    }

    private static ProfileNode Node(long id, string site, ProfileMetadata meta, ulong? hash = null, string user = "torvalds") =>
        new(id, site, user, $"https://{site.ToLowerInvariant()}.com/{user}", meta, null, hash);

    [Fact]
    public void Username_alone_is_not_a_signal()
    {
        var nodes = new[]
        {
            Node(1, "Alpha", new ProfileMetadata("torvalds", null, null, null, [])),
            Node(2, "Beta", new ProfileMetadata("Torvalds", null, null, null, [])),
            Node(3, "Gamma", ProfileMetadata.Empty),
        };
        var result = Correlator.Correlate(nodes);
        Assert.Empty(result.Signals);
        Assert.Empty(result.Identities);
        Assert.All(result.Confidence.Values, c => Assert.Equal(Confidence.None, c));
    }

    [Fact]
    public void Cross_link_avatar_and_name_build_one_identity()
    {
        const ulong face = 0x8F3C_21A7_55E0_0F19;
        var nodes = new[]
        {
            Node(1, "Github", new ProfileMetadata("Linus Torvalds", null, null, "x", ["https://mastodon.com/torvalds"]), face),
            Node(2, "Mastodon", new ProfileMetadata(null, null, null, "y", []), face ^ 0b101),      // foto quase igual
            Node(3, "Gitlab", new ProfileMetadata("Linus Torvalds", null, null, null, [])),           // só o nome
            Node(4, "Chess", new ProfileMetadata("Magnus", null, null, null, [])),                    // outra pessoa
        };
        var result = Correlator.Correlate(nodes);

        Assert.Contains(result.Signals, s => s.Kind == SignalKind.CrossLink && s.A == 1 && s.B == 2);
        Assert.Contains(result.Signals, s => s.Kind == SignalKind.SameAvatar);
        var identity = Assert.Single(result.Identities);
        Assert.Equal("Linus Torvalds", identity.Label);
        Assert.Equal([1L, 2L], identity.Members.Order());
        Assert.Equal([3L], identity.Possible);
        Assert.Equal(Confidence.High, result.Confidence[1]);
        Assert.Equal(Confidence.Possible, result.Confidence[3]);
        Assert.Equal(Confidence.None, result.Confidence[4]);
    }

    [Fact]
    public void Graph_node_ids_never_collide_with_accounts()
    {
        // Foto em comum entre as contas 0 e 1: o nó da foto não pode reusar o id de uma conta.
        const ulong photo = 0x0F0F_3C3C_5A5A_A5A5;
        var nodes = new[]
        {
            Node(0, "Alpha", new ProfileMetadata("Ana", null, null, null, []), photo),
            Node(1, "Beta", new ProfileMetadata("Bia", null, null, null, []), photo),
        };
        var graph = CaseGraph.Build(nodes, Correlator.Correlate(nodes));
        Assert.Contains(graph.Nodes, n => n.Kind == GraphNodeKind.Avatar);
        Assert.Equal(graph.Nodes.Count, graph.Nodes.Select(n => n.Id).Distinct().Count());
    }

    [Fact]
    public void Graph_has_attribute_nodes_and_exports_graphml()
    {
        var nodes = new[]
        {
            Node(1, "Alpha", new ProfileMetadata("Ana Souza", null, null, null, ["https://anasouza.example"])),
            Node(2, "Beta", new ProfileMetadata("Ana Souza", null, null, null, ["https://anasouza.example/"])),
            Node(3, "Gamma", ProfileMetadata.Empty),
        };
        var correlation = Correlator.Correlate(nodes);
        var graph = CaseGraph.Build(nodes, correlation);

        Assert.Equal(2, graph.Nodes.Count(n => n.Kind == GraphNodeKind.Account));
        Assert.Single(graph.Nodes, n => n.Kind == GraphNodeKind.Name && n.Label == "Ana Souza");
        Assert.Single(graph.Nodes, n => n.Kind == GraphNodeKind.Link && n.Label == "anasouza.example");
        Assert.All(graph.Nodes, n => Assert.InRange(n.X, 0, CaseGraph.Width));

        var path = Path.Combine(Path.GetTempPath(), $"nf-{Guid.NewGuid():N}.graphml");
        graph.WriteGraphMl(path);
        var xml = XDocument.Load(path);
        XNamespace ns = "http://graphml.graphdrawing.org/xmlns";
        Assert.Equal(graph.Nodes.Count, xml.Descendants(ns + "node").Count());
        Assert.Equal(graph.Edges.Count, xml.Descendants(ns + "edge").Count());
    }
}
