using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using NickFinder.App.Services;
using NickFinder.Core.Export;
using NickFinder.Core.Mojang;
using NickFinder.Core.Storage;

namespace NickFinder.App.ViewModels;

/// <summary>Lista de nicks com busca, filtros e ações (copiar, favoritar, verificar, exportar).</summary>
public abstract partial class ResultsViewModelBase(AppServices services, Action<string> toast) : ObservableObject
{
    protected const int MaxRows = 5000;

    protected AppServices Services { get; } = services;
    protected Action<string> Toast { get; } = toast;

    public ObservableCollection<NickItemViewModel> Results { get; } = [];
    protected readonly HashSet<string> Shown = new(StringComparer.Ordinal);

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private int _filterIndex;
    [ObservableProperty] private string _resultsInfo = "";

    public string[] FilterOptions { get; } = ["Livres", "Todos", "Em uso", "Bloqueados", "Favoritos"];

    protected ResultFilter Filter => (ResultFilter)FilterIndex;
    protected abstract int? LengthFilter { get; }

    partial void OnSearchChanged(string value) => Reload();
    partial void OnFilterIndexChanged(int value) => Reload();

    public void Reload()
    {
        var rows = Services.Database.Query(LengthFilter, Filter, Search, MaxRows);
        Results.Clear();
        Shown.Clear();
        foreach (var r in rows)
        {
            Results.Add(new NickItemViewModel(r));
            Shown.Add(r.Name);
        }
        UpdateInfo();
    }

    protected void UpdateInfo() =>
        ResultsInfo = Results.Count >= MaxRows
            ? $"Primeiros {Format.Number(MaxRows)}"
            : $"{Format.Number(Results.Count)} nicks";

    protected bool Matches(string name, NameStatus status, bool favorite)
    {
        if (!string.IsNullOrWhiteSpace(Search) && !name.Contains(Search.Trim(), StringComparison.OrdinalIgnoreCase)) return false;
        return Filter switch
        {
            ResultFilter.Free => status.IsFree(),
            ResultFilter.Taken => status == NameStatus.Taken,
            ResultFilter.Blocked => status == NameStatus.Blocked,
            ResultFilter.Favorites => favorite,
            _ => true,
        };
    }

    [RelayCommand]
    private void Copy(NickItemViewModel? item)
    {
        if (item is null) return;
        try
        {
            Clipboard.SetText(item.Name);
            Toast($"“{item.Name}” copiado");
        }
        catch (Exception)
        {
            Toast("Não foi possível acessar a área de transferência");
        }
    }

    [RelayCommand]
    private void CopyAll()
    {
        if (Results.Count == 0) return;
        try
        {
            Clipboard.SetText(string.Join(Environment.NewLine, Results.Select(r => r.Name)));
            Toast($"{Format.Number(Results.Count)} nicks copiados");
        }
        catch (Exception)
        {
            Toast("Não foi possível acessar a área de transferência");
        }
    }

    [RelayCommand]
    private void ToggleFavorite(NickItemViewModel? item)
    {
        if (item is null) return;
        item.Favorite = !item.Favorite;
        Services.Database.SetFavorite(item.Name, item.Favorite);
        Toast(item.Favorite ? $"“{item.Name}” nos favoritos" : $"“{item.Name}” removido dos favoritos");
        OnFavoriteChanged(item);
    }

    protected virtual void OnFavoriteChanged(NickItemViewModel item) { }

    [RelayCommand]
    private void OpenNameMc(NickItemViewModel? item)
    {
        if (item is null) return;
        Process.Start(new ProcessStartInfo($"https://namemc.com/search?q={Uri.EscapeDataString(item.Name)}") { UseShellExecute = true });
    }

    [RelayCommand]
    private async Task Verify(NickItemViewModel? item)
    {
        if (item is null || item.IsChecking) return;
        item.IsChecking = true;
        try
        {
            var checker = Services.CreateChecker();
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var result = (await Task.Run(() => checker.CheckBatchAsync([item.Name], cts.Token))).Single();
            Services.Database.SaveResults([result]);
            item.Status = result.Status;
            item.CheckedAt = DateTimeOffset.UtcNow;
            Toast($"“{item.Name}”: {result.Status.ToDisplay()}");
            if (Services.Client.AccessToken is null && Services.Account.IsSignedIn)
                Services.Account.Expire("A sessão expirou. Entre novamente.");
        }
        catch (Exception ex)
        {
            Toast($"Falha ao verificar: {ex.Message}");
        }
        finally
        {
            item.IsChecking = false;
        }
    }

    [RelayCommand]
    private void Export(string? format)
    {
        var fmt = format switch { "csv" => ExportFormat.Csv, "json" => ExportFormat.Json, _ => ExportFormat.Txt };
        var dialog = new SaveFileDialog
        {
            FileName = ExportFileName,
            Filter = fmt switch
            {
                ExportFormat.Csv => "Planilha CSV|*.csv",
                ExportFormat.Json => "JSON|*.json",
                _ => "Texto|*.txt",
            },
        };
        if (dialog.ShowDialog() != true) return;

        // Exporta tudo que bate com o filtro, não só as linhas visíveis.
        var rows = Services.Database.Query(LengthFilter, Filter, Search, int.MaxValue);
        Exporter.Write(dialog.FileName, rows, fmt);
        Toast($"{Format.Number(rows.Count)} nicks exportados");
    }

    protected abstract string ExportFileName { get; }
}
