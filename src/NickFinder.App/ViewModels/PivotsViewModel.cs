using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NickFinder.App.Services;
using NickFinder.Core.Osint;

namespace NickFinder.App.ViewModels;

/// <summary>Aba Pivôs de um caso: e-mails, domínios e usernames para seguir a partir do que foi encontrado.</summary>
public sealed partial class PivotsViewModel : ObservableObject
{
    private readonly AppServices _services;
    private readonly InvestigationCase _case;
    private readonly Action<string> _toast;
    private readonly Action<string> _useUsername;
    private readonly Action _auditChanged;
    private CancellationTokenSource? _cts;

    public PivotsViewModel(InvestigationCase c, AppServices services, Action<string> toast, Action<string> useUsername, Action auditChanged)
    {
        _case = c;
        _services = services;
        _toast = toast;
        _useUsername = useUsername;
        _auditChanged = auditChanged;
        Reload();
    }

    public ObservableCollection<PivotItem> Items { get; } = [];

    [ObservableProperty] private string _newPivot = "";
    [ObservableProperty] private string? _formError;
    [ObservableProperty] private string _statusText = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection), nameof(CanUseUsername))]
    [NotifyCanExecuteChangedFor(nameof(InvestigateCommand))]
    private PivotItem? _selected;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(InvestigateCommand), nameof(SuggestCommand))]
    private bool _isBusy;

    public bool HasSelection => Selected is not null;
    public bool CanUseUsername => Selected?.Pivot.Kind == PivotKind.Username;
    public bool IsEmpty => Items.Count == 0;
    public string ScopeReminder => $"Antes de investigar, confira se o pivô está dentro do escopo do caso: {(_case.Scope.Length > 0 ? _case.Scope : _case.Target)}.";

    public void Reload()
    {
        var selectedId = Selected?.Pivot.Id;
        Items.Clear();
        foreach (var p in _services.Cases.GetPivots(_case.Id)
                     .OrderBy(p => p.InvestigatedAtUtc is null ? 1 : 0).ThenBy(p => p.Kind).ThenBy(p => p.Value))
            Items.Add(new PivotItem(p));
        Selected = Items.FirstOrDefault(i => i.Pivot.Id == selectedId) ?? Items.FirstOrDefault();
        OnPropertyChanged(nameof(IsEmpty));
        StatusText = Items.Count == 0
            ? ""
            : $"{Plural(Items.Count, "pivô", "pivôs")}, {Plural(Items.Count(i => i.Pivot.Report is not null), "investigado", "investigados")}";
    }

    [RelayCommand]
    private void Add()
    {
        FormError = null;
        var pivot = _services.CreatePivotService().AddManual(_case, NewPivot);
        if (pivot is null)
        {
            FormError = "Digite um e-mail, um domínio (exemplo.com) ou um username.";
            return;
        }
        NewPivot = "";
        Reload();
        Selected = Items.FirstOrDefault(i => i.Pivot.Id == pivot.Id);
        _auditChanged();
    }

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private void Suggest()
    {
        var added = _services.CreatePivotService().DiscoverFromProfiles(_case);
        Reload();
        _auditChanged();
        _toast(added switch
        {
            0 => "Nenhum pivô novo nos perfis",
            1 => "1 pivô novo",
            _ => $"{added} pivôs novos",
        });
    }

    [RelayCommand(CanExecute = nameof(CanInvestigate))]
    private async Task Investigate()
    {
        if (Selected is not { } item) return;
        _cts = new CancellationTokenSource();
        IsBusy = true;
        StatusText = $"Investigando {item.Value}…";
        try
        {
            var service = _services.CreatePivotService();
            var report = await Task.Run(() => service.InvestigateAsync(_case, item.Pivot, _cts.Token));
            Reload();
            StatusText = report.Leads.Count == 0
                ? $"{item.Value}: investigado"
                : $"{item.Value}: investigado, {Plural(report.Leads.Count, "pista nova", "pistas novas")}";
        }
        catch (OperationCanceledException)
        {
            StatusText = "Interrompido";
        }
        catch (Exception ex)
        {
            StatusText = $"Falhou: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            _auditChanged();
        }
    }

    private static string Plural(int n, string one, string many) => $"{n} {(n == 1 ? one : many)}";

    private bool NotBusy() => !IsBusy;
    private bool CanInvestigate() => !IsBusy && Selected is { Pivot.Kind: not PivotKind.Username };

    public void Stop() => _cts?.Cancel();

    [RelayCommand]
    private void UseUsername()
    {
        if (Selected is { Pivot.Kind: PivotKind.Username } item) _useUsername(item.Value);
    }

    [RelayCommand]
    private void OpenUrl(string? url)
    {
        if (!string.IsNullOrEmpty(url) && Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "http" or "https")
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }
}

public sealed class PivotItem(Pivot pivot)
{
    public Pivot Pivot { get; } = pivot;
    public string Value => Pivot.Value;
    public string KindText => Pivot.Kind.ToDisplay();
    public string SourceText => $"Origem: {Pivot.Source}";
    public string StateText => Pivot.InvestigatedAtUtc is { } at
        ? $"Investigado em {at.ToLocalTime():dd/MM HH:mm}"
        : Pivot.Kind == PivotKind.Username ? "Verificar nos sites" : "Não investigado";
    public bool Investigated => Pivot.Report is not null;
    public string ActionText => Investigated ? "Investigar de novo" : "Investigar";

    public IReadOnlyList<SectionItem> Sections => Pivot.Report is { } r
        ? r.Sections.Select(s => new SectionItem(s)).ToList()
        : [];

    public string SourcesText => Pivot.Report is { } r
        ? "Fontes consultadas: " + string.Join("; ", r.Sources.Select(s => $"{s.Name} (HTTP {(s.Status == 0 ? "sem resposta" : s.Status)})"))
        : "";

    public string EmptyText => Pivot.Kind == PivotKind.Username
        ? "Usernames são procurados nos sites do catálogo. Use \"Verificar nos sites\" para colocá-lo na lista da esquerda."
        : Pivot.Kind == PivotKind.Domain
            ? "Investigar consulta DNS, segurança de e-mail (SPF e DMARC), registro (RDAP), subdomínios em certificados públicos e a página inicial."
            : "Investigar consulta o domínio do e-mail, o perfil público no Gravatar e, com a chave configurada, vazamentos no Have I Been Pwned.";
}

public sealed class SectionItem(PivotSection section)
{
    public string Title => section.Title;
    public string? Note => section.Note;
    public IReadOnlyList<LineItem> Lines { get; } = section.Lines.Select(l => new LineItem(l)).ToList();
}

public sealed class LineItem(PivotLine line)
{
    public string Label => line.Label;
    public string Value => line.Value;
    public string? Url => line.Url;
    public bool HasUrl => line.Url is not null;
    public string ToneColor => line.Tone switch
    {
        Tone.Good => "#12B76A",
        Tone.Warn => "#F79009",
        Tone.Bad => "#F04438",
        _ => "Transparent",
    };
}
