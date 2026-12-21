using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NickFinder.App.Services;
using NickFinder.Core.Storage;

namespace NickFinder.App.ViewModels;

public sealed partial class FavoritesViewModel : ResultsViewModelBase
{
    public FavoritesViewModel(AppServices services, Action<string> toast) : base(services, toast)
    {
        FilterIndex = (int)ResultFilter.Favorites;
    }

    protected override int? LengthFilter => null;
    protected override string ExportFileName => "nicks-favoritos";

    [ObservableProperty] private bool _isCheckingAll;

    protected override void OnFavoriteChanged(NickItemViewModel item)
    {
        if (!item.Favorite)
        {
            Results.Remove(item);
            Shown.Remove(item.Name);
            UpdateInfo();
        }
    }

    [RelayCommand]
    private async Task CheckAll()
    {
        if (IsCheckingAll || Results.Count == 0) return;
        IsCheckingAll = true;
        try
        {
            var checker = Services.CreateChecker();
            var items = Results.ToList();
            foreach (var chunk in items.Chunk(10))
            {
                foreach (var i in chunk) i.IsChecking = true;
                var results = await Task.Run(() => checker.CheckBatchAsync(chunk.Select(c => c.Name).ToList(), CancellationToken.None));
                Services.Database.SaveResults(results);
                foreach (var (name, status) in results)
                {
                    var item = chunk.First(c => c.Name == name);
                    item.Status = status;
                    item.CheckedAt = DateTimeOffset.UtcNow;
                    item.IsChecking = false;
                }
            }
            Toast("Favoritos verificados");
        }
        catch (Exception ex)
        {
            Toast($"Falha ao verificar: {ex.Message}");
        }
        finally
        {
            foreach (var i in Results) i.IsChecking = false;
            IsCheckingAll = false;
        }
    }
}
