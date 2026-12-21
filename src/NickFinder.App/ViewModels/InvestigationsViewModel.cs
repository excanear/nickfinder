using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NickFinder.App.Services;
using NickFinder.Core.Osint;

namespace NickFinder.App.ViewModels;

/// <summary>Lista de casos e formulário de novo caso. Abrir um caso mostra o <see cref="CaseViewModel"/>.</summary>
public sealed partial class InvestigationsViewModel : ObservableObject
{
    private readonly AppServices _services;
    private readonly Action<string> _toast;

    public InvestigationsViewModel(AppServices services, Action<string> toast)
    {
        _services = services;
        _toast = toast;
        Reload();
    }

    public ObservableCollection<CaseListItem> Cases { get; } = [];

    [ObservableProperty] private CaseViewModel? _openCase;
    [ObservableProperty] private bool _isCreating;

    [ObservableProperty] private string _newName = "";
    [ObservableProperty] private string _newTarget = "";
    [ObservableProperty] private string _newScope = "";
    [ObservableProperty] private string _newAuthorization = "";
    [ObservableProperty] private string? _formError;

    public bool HasCases => Cases.Count > 0;
    public bool IsRunning => OpenCase?.IsRunning == true;

    public void Reload()
    {
        Cases.Clear();
        foreach (var c in _services.Cases.ListCases())
        {
            var findings = _services.Cases.GetFindings(c.Id);
            Cases.Add(new CaseListItem(c, findings.Count(f => f.Status == FindingStatus.Found), findings.Count));
        }
        OnPropertyChanged(nameof(HasCases));
    }

    [RelayCommand]
    private void StartNew()
    {
        NewName = NewTarget = NewScope = NewAuthorization = "";
        FormError = null;
        IsCreating = true;
    }

    [RelayCommand]
    private void CancelNew() => IsCreating = false;

    [RelayCommand]
    private void Create()
    {
        try
        {
            var c = _services.Cases.CreateCase(NewName, NewTarget, NewScope, NewAuthorization);
            IsCreating = false;
            Reload();
            Open(c);
            _toast("Caso criado");
        }
        catch (ArgumentException ex)
        {
            FormError = ex.Message;
        }
    }

    [RelayCommand]
    private void OpenItem(CaseListItem? item)
    {
        if (item is not null) Open(item.Case);
    }

    private void Open(InvestigationCase c) => OpenCase = new CaseViewModel(c, _services, _toast, Back);

    private void Back()
    {
        if (OpenCase?.IsRunning == true) return;
        OpenCase = null;
        Reload();
    }

    public async Task StopAsync()
    {
        if (OpenCase is not null) await OpenCase.StopAsync();
    }
}

public sealed class CaseListItem(InvestigationCase c, int found, int checks)
{
    public InvestigationCase Case { get; } = c;
    public string Name => Case.Name;
    public string Target => string.IsNullOrWhiteSpace(Case.Target) ? "Sem alvo definido" : Case.Target;
    public string Created => Case.CreatedAtUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm");
    public string Summary => checks == 0 ? "Nenhuma verificação" : $"{Format.Number(found)} contas em {Format.Number(checks)} verificações";
}
