using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using NickFinder.App.Services;
using NickFinder.Core.Osint;

namespace NickFinder.App.ViewModels;

/// <summary>Um caso aberto: usernames, verificação nos sites, achados e auditoria.</summary>
public sealed partial class CaseViewModel : ObservableObject
{
    private readonly AppServices _services;
    private readonly Action<string> _toast;
    private readonly Action _back;
    private readonly List<FindingItem> _all = [];
    private readonly Dictionary<(string Site, string Username), FindingItem> _index = [];
    private CancellationTokenSource? _cts;

    public CaseViewModel(InvestigationCase c, AppServices services, Action<string> toast, Action back)
    {
        Case = c;
        _services = services;
        _toast = toast;
        _back = back;
        Usernames = c.Target;

        Pivots = new PivotsViewModel(c, services, toast, UseUsername, () => { if (TabIndex == 4) RefreshAudit(); });
        CategoryOptions = ["Todas as categorias", .. Catalog.Categories.Where(cat => _services.Settings.IncludeNsfwSites || !cat.Contains("NSFW"))];
        LoadAnalysis();
        LoadFindings();
        RefreshAudit();
        RefreshPreview();
    }

    public InvestigationCase Case { get; }
    public PivotsViewModel Pivots { get; }

    /// <summary>Coloca um username vindo de um pivô na lista de verificação.</summary>
    private void UseUsername(string username)
    {
        var current = Usernames.Split([',', ';', '\n', '\r', ' '], StringSplitOptions.RemoveEmptyEntries);
        if (!current.Contains(username, StringComparer.OrdinalIgnoreCase))
            Usernames = string.Join(Environment.NewLine, current.Append(username));
        TabIndex = 0;
        _toast($"{username} adicionado. Clique em Verificar para procurar nos sites.");
    }
    private SiteCatalog Catalog => _services.Catalog;

    public string Title => Case.Name;
    public string Subtitle => $"Aberto em {Case.CreatedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm}. {Case.Scope}".TrimEnd(' ', '.');
    public string Authorization => Case.Authorization;

    // ---------- Entrada ----------

    [ObservableProperty] private string _usernames = "";
    [ObservableProperty] private bool _separators = true;
    [ObservableProperty] private bool _leet;
    [ObservableProperty] private string _suffixes = "";
    [ObservableProperty] private int _categoryIndex;
    [ObservableProperty] private string _previewText = "";

    public string[] CategoryOptions { get; }

    partial void OnUsernamesChanged(string value) => RefreshPreview();
    partial void OnSeparatorsChanged(bool value) => RefreshPreview();
    partial void OnLeetChanged(bool value) => RefreshPreview();
    partial void OnSuffixesChanged(string value) => RefreshPreview();
    partial void OnCategoryIndexChanged(int value) => RefreshPreview();

    private List<string> BuildUsernames() => VariantGenerator.Generate(
        Usernames.Split([',', ';', '\n', '\r', ' '], StringSplitOptions.RemoveEmptyEntries),
        new VariantOptions { Separators = Separators, Leet = Leet, Suffixes = Suffixes });

    private List<SiteDefinition> BuildSites()
    {
        var sites = Catalog.Sites.Where(s => _services.Settings.IncludeNsfwSites || !s.IsNsfw);
        if (CategoryIndex > 0)
        {
            var cat = CategoryOptions[CategoryIndex];
            sites = sites.Where(s => s.Category.Equals(cat, StringComparison.OrdinalIgnoreCase));
        }
        return sites.ToList();
    }

    private void RefreshPreview()
    {
        var names = BuildUsernames();
        var sites = BuildSites();
        PreviewText = names.Count == 0
            ? "Informe pelo menos um username."
            : $"{Format.Number(names.Count)} {(names.Count == 1 ? "username" : "usernames")} × {Format.Number(sites.Count)} sites = {Format.Number((long)names.Count * sites.Count)} verificações";
        StartCommand.NotifyCanExecuteChanged();
    }

    // ---------- Execução ----------

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand))]
    [NotifyCanExecuteChangedFor(nameof(AnalyzeCommand))]
    private bool _isRunning;

    [ObservableProperty] private double _progress;
    [ObservableProperty] private string _progressText = "";

    private bool CanStart() => !IsRunning && BuildUsernames().Count > 0;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task Start()
    {
        var names = BuildUsernames();
        var sites = BuildSites();
        _cts = new CancellationTokenSource();
        IsRunning = true;
        Progress = 0;
        ProgressText = "Iniciando…";

        var progress = new Progress<InvestigationProgress>(p =>
        {
            Progress = p.Total == 0 ? 100 : p.Done * 100.0 / p.Total;
            ProgressText = p.Analyzing
                ? $"Analisando perfis: {Format.Number(p.Done)} de {Format.Number(p.Total)}"
                : $"{Format.Number(p.Done)} de {Format.Number(p.Total)}";
            if (p.Latest is not null) Upsert(p.Latest);
        });

        try
        {
            var runner = _services.CreateInvestigationRunner();
            await Task.Run(() => runner.RunAsync(Case, new InvestigationRequest(names, sites, _services.Settings.KeepEvidence), progress, _cts.Token));
            LoadAnalysis();
            var pivotNote = SuggestPivots();
            ProgressText = $"Concluído: {Format.Number(FoundCount)} contas encontradas, {IdentityCountText}{pivotNote}";
            if (_services.Settings.NotifyOnComplete)
                Notifier.Show("Verificação concluída", $"{Case.Name}: {Format.Number(FoundCount)} contas encontradas.");
        }
        catch (OperationCanceledException)
        {
            ProgressText = "Interrompido";
        }
        catch (Exception ex)
        {
            ProgressText = $"Falhou: {ex.Message}";
        }
        finally
        {
            IsRunning = false;
            ApplyFilter();
            RefreshAudit();
        }
    }

    [RelayCommand]
    private void Stop() => _cts?.Cancel();

    public async Task StopAsync()
    {
        Pivots.Stop();
        while (Pivots.IsBusy) await Task.Delay(50);
        _cts?.Cancel();
        while (IsRunning) await Task.Delay(50);
    }

    [RelayCommand]
    private void Back() => _back();

    // ---------- Achados ----------

    public ObservableCollection<FindingItem> Findings { get; } = [];

    [ObservableProperty] private int _statusFilterIndex;
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private int _foundCount;
    [ObservableProperty] private int _inconclusiveCount;
    [ObservableProperty] private int _notFoundCount;
    [ObservableProperty] private int _errorCount;

    public string[] StatusFilterOptions { get; } = ["Encontradas", "Inconclusivas", "Não encontradas", "Erros", "Todas"];

    partial void OnStatusFilterIndexChanged(int value) => ApplyFilter();
    partial void OnFoundCountChanged(int value) => AnalyzeCommand.NotifyCanExecuteChanged();
    partial void OnSearchChanged(string value) => ApplyFilter();

    private void LoadFindings()
    {
        _all.Clear();
        _index.Clear();
        _all.AddRange(_services.Cases.GetFindings(Case.Id).Select(Item));
        foreach (var f in _all) _index[(f.Site, f.Username)] = f;
        Recount();
        ApplyFilter();
    }

    private void Upsert(Finding f)
    {
        var key = (f.Site, f.Username);
        var item = Item(f);
        if (_index.TryGetValue(key, out var old))
        {
            Count(old.Status, -1);
            _all[_all.IndexOf(old)] = item;
        }
        else
        {
            _all.Add(item);
        }
        _index[key] = item;
        Count(item.Status, +1);

        var shownIndex = old is null ? -1 : Findings.IndexOf(old);
        if (Matches(item))
        {
            if (shownIndex >= 0) Findings[shownIndex] = item; else Findings.Add(item);
        }
        else if (shownIndex >= 0)
        {
            Findings.RemoveAt(shownIndex);
        }
    }

    private void Count(FindingStatus status, int delta)
    {
        switch (status)
        {
            case FindingStatus.Found: FoundCount += delta; break;
            case FindingStatus.Inconclusive: InconclusiveCount += delta; break;
            case FindingStatus.NotFound: NotFoundCount += delta; break;
            default: ErrorCount += delta; break;
        }
    }

    private void Recount()
    {
        FoundCount = InconclusiveCount = NotFoundCount = ErrorCount = 0;
        foreach (var f in _all) Count(f.Status, +1);
    }

    private bool Matches(FindingItem f)
    {
        var statusOk = StatusFilterIndex switch
        {
            0 => f.Status == FindingStatus.Found,
            1 => f.Status == FindingStatus.Inconclusive,
            2 => f.Status == FindingStatus.NotFound,
            3 => f.Status == FindingStatus.Error,
            _ => true,
        };
        if (!statusOk) return false;
        if (string.IsNullOrWhiteSpace(Search)) return true;
        var q = Search.Trim();
        return f.Site.Contains(q, StringComparison.OrdinalIgnoreCase) || f.Username.Contains(q, StringComparison.OrdinalIgnoreCase)
               || f.Category.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void ApplyFilter()
    {
        Findings.Clear();
        foreach (var f in _all.Where(Matches).OrderBy(f => f.Site, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Username))
            Findings.Add(f);
    }

    [RelayCommand]
    private void OpenProfile(FindingItem? f)
    {
        if (f is not null) Process.Start(new ProcessStartInfo(f.ProfileUrl) { UseShellExecute = true });
    }

    [RelayCommand]
    private void CopyUrl(FindingItem? f)
    {
        if (f is null) return;
        try
        {
            Clipboard.SetText(f.ProfileUrl);
            _toast("Link copiado");
        }
        catch (Exception)
        {
            _toast("Não foi possível acessar a área de transferência");
        }
    }

    [RelayCommand]
    private void OpenEvidence(FindingItem? f)
    {
        if (f?.EvidencePath is { } path && File.Exists(path))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        else
            _toast("Sem arquivo de evidência para este achado");
    }

    // ---------- Auditoria ----------

    public ObservableCollection<AuditEntry> Audit { get; } = [];

    /// <summary>0 achados, 1 identidades, 2 grafo, 3 pivôs, 4 auditoria.</summary>
    [ObservableProperty] private int _tabIndex;

    partial void OnTabIndexChanged(int value)
    {
        if (value == 3) Pivots.Reload();
        if (value == 4) RefreshAudit();
    }

    [ObservableProperty] private string _chainText = "";
    [ObservableProperty] private bool _chainValid = true;

    private void RefreshAudit()
    {
        Audit.Clear();
        foreach (var a in _services.Cases.GetAudit(Case.Id)) Audit.Add(a);
        var check = _services.Cases.VerifyChain(Case.Id);
        ChainValid = check.Valid;
        ChainText = check.Valid
            ? $"Registro íntegro: {check.Entries} entradas, cadeia de hashes verificada"
            : $"Registro alterado: a cadeia de hashes quebra na entrada {check.BrokenAtId}";
    }

    // ---------- Relatório ----------

    [RelayCommand]
    private void Export(string? format)
    {
        var fmt = format ?? "html";
        var dialog = new SaveFileDialog
        {
            FileName = fmt == "graphml" ? $"grafo-{Slug(Case.Name)}" : $"relatorio-{Slug(Case.Name)}",
            Filter = fmt switch
            {
                "json" => "JSON|*.json",
                "csv" => "Planilha CSV|*.csv",
                "graphml" => "GraphML (Gephi, yEd)|*.graphml",
                _ => "Relatório HTML|*.html",
            },
        };
        if (dialog.ShowDialog() != true) return;

        var findings = _services.Cases.GetFindings(Case.Id);
        _services.Cases.Audit(Case.Id, "relatorio_exportado", $"formato={fmt}; arquivo={Path.GetFileName(dialog.FileName)}");
        var audit = _services.Cases.GetAudit(Case.Id);
        var chain = _services.Cases.VerifyChain(Case.Id);
        switch (fmt)
        {
            case "json": ReportWriter.WriteJson(dialog.FileName, Case, findings, audit, chain, Analysis, _services.Cases.GetPivots(Case.Id)); break;
            case "csv": ReportWriter.WriteCsv(dialog.FileName, findings); break;
            case "graphml": (Analysis?.Graph ?? new CaseGraph([], [])).WriteGraphMl(dialog.FileName); break;
            default: ReportWriter.WriteHtml(dialog.FileName, Case, findings, audit, chain, Analysis, _services.Cases.GetPivots(Case.Id)); break;
        }
        RefreshAudit();
        _toast("Relatório exportado");
        if (fmt == "html") Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
    }

    [RelayCommand]
    private void OpenEvidenceFolder()
    {
        var dir = Path.Combine(AppServices.EvidenceFolder, $"caso-{Case.Id}");
        Directory.CreateDirectory(dir);
        Process.Start(new ProcessStartInfo(dir) { UseShellExecute = true });
    }

    // ---------- Análise de perfis (v2) ----------

    private Dictionary<long, CaseStore.StoredProfile> _profiles = [];
    private CorrelationResult _correlation = CorrelationResult.Empty;

    /// <summary>Análise atual, para os relatórios. Null se os perfis ainda não foram analisados.</summary>
    public CaseAnalysis? Analysis { get; private set; }

    public ObservableCollection<IdentityItem> Identities { get; } = [];
    public ObservableCollection<MemberItem> Unlinked { get; } = [];
    public ObservableCollection<GraphNodeItem> GraphNodes { get; } = [];
    public ObservableCollection<GraphEdgeItem> GraphEdges { get; } = [];

    [ObservableProperty] private bool _isAnalyzed;
    [ObservableProperty] private string _identitySummary = "";
    [ObservableProperty] private string _identityCountText = "";
    [ObservableProperty] private string _unlinkedSummary = "";

    public bool HasGraph => GraphNodes.Count > 0;

    private FindingItem Item(Finding f)
    {
        var item = new FindingItem(f);
        if (_profiles.TryGetValue(f.Id, out var p)) item.DisplayName = p.Meta.DisplayName;
        if (_correlation.IdentityOf.TryGetValue(f.Id, out var number))
        {
            var high = _correlation.Confidence.GetValueOrDefault(f.Id) == Confidence.High;
            item.IdentityText = high ? $"Identidade {number}" : $"Possível {number}";
            item.IdentityColor = ReportWriter.IdentityColor(number);
        }
        return item;
    }

    private void LoadAnalysis()
    {
        _profiles = _services.Cases.GetProfiles(Case.Id);
        IsAnalyzed = _profiles.Count > 0;
        var nodes = _services.Cases.GetProfileNodes(Case.Id);
        _correlation = IsAnalyzed ? Correlator.Correlate(nodes) : CorrelationResult.Empty;
        var graph = CaseGraph.Build(nodes, _correlation);
        Analysis = IsAnalyzed ? new CaseAnalysis(_profiles, _correlation, graph) : null;
        var byId = nodes.ToDictionary(n => n.FindingId);

        MemberItem Member(long id)
        {
            var n = byId[id];
            _profiles.TryGetValue(id, out var p);
            return new MemberItem(n, p, _correlation.Confidence.GetValueOrDefault(id));
        }

        Identities.Clear();
        foreach (var identity in _correlation.Identities)
        {
            var ids = identity.Members.Concat(identity.Possible).ToHashSet();
            var kinds = _correlation.Signals.Where(sg => ids.Contains(sg.A) && ids.Contains(sg.B))
                .GroupBy(sg => sg.Kind).OrderBy(g => g.Key)
                .Select(g => $"{g.Key.KindText()} ({g.Count()})");
            Identities.Add(new IdentityItem(
                $"Identidade {identity.Number}: {identity.Label}",
                $"{identity.Members.Count} contas ligadas" +
                (identity.Possible.Count > 0 ? $", {identity.Possible.Count} possíveis" : "") +
                $". Sinais: {string.Join(", ", kinds)}.",
                ReportWriter.IdentityColor(identity.Number),
                identity.Members.Select(Member).Concat(identity.Possible.Select(Member)).ToList()));
        }

        Unlinked.Clear();
        var loose = nodes.Where(n => _correlation.Confidence.GetValueOrDefault(n.FindingId) == Confidence.None).ToList();
        foreach (var n in loose.Where(n => _profiles.TryGetValue(n.FindingId, out var p) && p.Meta.DisplayName is not null)
                     .OrderBy(n => n.Site, StringComparer.OrdinalIgnoreCase))
            Unlinked.Add(Member(n.FindingId));

        IdentityCountText = _correlation.Identities.Count switch
        {
            0 => "nenhuma identidade",
            1 => "1 identidade",
            var c => $"{c} identidades",
        };
        IdentitySummary = !IsAnalyzed
            ? "Os perfis deste caso ainda não foram analisados."
            : $"{char.ToUpper(IdentityCountText[0])}{IdentityCountText[1..]} em {Format.Number(nodes.Count)} contas encontradas. " +
              "Contas entram numa identidade por sinais em comum, nunca só pelo username.";
        UnlinkedSummary = loose.Count == 0
            ? ""
            : $"{Format.Number(loose.Count)} contas sem nenhum sinal em comum. Podem ser de outras pessoas com o mesmo username. " +
              (Unlinked.Count > 0 ? "Estas têm um nome no perfil:" : "");

        GraphEdges.Clear();
        GraphNodes.Clear();
        var pos = graph.Nodes.ToDictionary(n => n.Id);
        foreach (var e in graph.Edges)
            if (pos.TryGetValue(e.From, out var a) && pos.TryGetValue(e.To, out var b))
                GraphEdges.Add(new GraphEdgeItem(a.X, a.Y, b.X, b.Y, e.Label == "aponta para", e.Label));
        foreach (var n in graph.Nodes)
        {
            string? url = n.FindingId is { } fid && byId.TryGetValue(fid, out var pn) ? pn.ProfileUrl : null;
            var tip = n.Kind switch
            {
                GraphNodeKind.Account => $"{n.Label}\n{url}",
                GraphNodeKind.Name => $"Nome em comum: {n.Label}",
                GraphNodeKind.Avatar => n.Label,
                GraphNodeKind.Email => $"E-mail em comum: {n.Label}",
                _ => $"Link em comum: {n.Label}",
            };
            GraphNodes.Add(new GraphNodeItem(n.X, n.Y, n.Label, n.Kind == GraphNodeKind.Account,
                n.Kind == GraphNodeKind.Account ? ReportWriter.IdentityColor(n.Identity) : "#FFFFFF", tip, url));
        }
        OnPropertyChanged(nameof(HasGraph));

        // Atualiza nomes e identidades na tabela de achados.
        if (_all.Count > 0) LoadFindings();
    }

    [RelayCommand(CanExecute = nameof(CanAnalyze))]
    private async Task Analyze()
    {
        _cts = new CancellationTokenSource();
        IsRunning = true;
        Progress = 0;
        ProgressText = "Analisando perfis…";
        var progress = new Progress<AnalysisProgress>(p =>
        {
            Progress = p.Total == 0 ? 100 : p.Done * 100.0 / p.Total;
            ProgressText = $"Analisando perfis: {Format.Number(p.Done)} de {Format.Number(p.Total)}";
        });
        try
        {
            var analyzer = _services.CreateAnalyzer();
            await Task.Run(() => analyzer.AnalyzeAsync(Case, null, _services.Settings.KeepEvidence, progress, _cts.Token));
            LoadAnalysis();
            ProgressText = $"Análise concluída: {IdentityCountText}" + SuggestPivots();
        }
        catch (OperationCanceledException)
        {
            ProgressText = "Interrompido";
        }
        catch (Exception ex)
        {
            ProgressText = $"Falhou: {ex.Message}";
        }
        finally
        {
            IsRunning = false;
            RefreshAudit();
        }
    }

    private bool CanAnalyze() => !IsRunning && FoundCount > 0;

    /// <summary>Depois de cada análise, e-mails e domínios dos perfis viram pivôs sugeridos (nada é investigado sozinho).</summary>
    private string SuggestPivots()
    {
        var added = _services.CreatePivotService().DiscoverFromProfiles(Case);
        Pivots.Reload();
        return added switch { 0 => "", 1 => ". 1 pivô sugerido", _ => $". {added} pivôs sugeridos" };
    }

    [RelayCommand]
    private void OpenUrl(string? url)
    {
        if (!string.IsNullOrEmpty(url)) Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }

    private static string Slug(string s) =>
        new string(s.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
}

public sealed class FindingItem(Finding f)
{
    public Finding Finding { get; } = f;
    public string Site => Finding.Site;
    public string Category => Finding.Category;
    public string Username => Finding.Username;
    public FindingStatus Status => Finding.Status;
    public string StatusText => Status.ToDisplay();
    public string ProfileUrl => Finding.ProfileUrl;
    public string? EvidencePath => Finding.EvidencePath;
    public string HttpText => Finding.HttpCode == 0 ? (Finding.Error ?? "—") : Finding.HttpCode.ToString();
    public string ShaShort => Finding.Sha256 is { Length: > 12 } s ? s[..12] : "—";
    public string? Sha256 => Finding.Sha256;

    /// <summary>Nome no perfil, quando a análise encontrou.</summary>
    public string? DisplayName { get; set; }
    public string? IdentityText { get; set; }
    public string IdentityColor { get; set; } = "#98A2B3";

    /// <summary>Mesmas chaves de cor do resto do app.</summary>
    public string StatusKind => Status switch
    {
        FindingStatus.Found => "Free",
        FindingStatus.Inconclusive => "Maybe",
        FindingStatus.Error => "Taken",
        _ => "Pending",
    };
}

public sealed record IdentityItem(string Title, string Summary, string Color, IReadOnlyList<MemberItem> Members);

public sealed class MemberItem(ProfileNode node, CaseStore.StoredProfile? profile, Confidence confidence)
{
    public string Site => node.Site;
    public string Username => node.Username;
    public string ProfileUrl => node.ProfileUrl;
    public string DisplayName => profile?.Meta.DisplayName ?? "Sem nome no perfil";
    public string? Bio => profile?.Meta.Bio;
    public string? Location => profile?.Meta.Location;
    public string LinksText => profile is { Meta.Links.Count: > 0 } p ? string.Join("   ", p.Meta.Links.Take(4)) : "";
    public string? AvatarPath => profile?.AvatarPath is { } path && File.Exists(path) ? path : null;
    public string Initial => (profile?.Meta.DisplayName ?? node.Site).Trim() is { Length: > 0 } t ? t[..1].ToUpperInvariant() : "?";
    public string ConfidenceText => confidence switch
    {
        Confidence.High => "Alta",
        Confidence.Possible => "Possível",
        _ => "",
    };
}

public sealed record GraphNodeItem(double X, double Y, string Label, bool IsAccount, string Fill, string Tooltip, string? Url)
{
    public double Left => X - (IsAccount ? 11 : 8);
    public double Top => Y - (IsAccount ? 11 : 8);
    public string ShortLabel => Label.Length > 28 ? Label[..27] + "…" : Label;
}

public sealed record GraphEdgeItem(double X1, double Y1, double X2, double Y2, bool Direct, string Label);
