using System.Collections.ObjectModel;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NickFinder.App.Services;

namespace NickFinder.App.ViewModels;

public sealed partial class NavItem(string title, string glyph, object page) : ObservableObject
{
    public string Title { get; } = title;
    public string Glyph { get; } = glyph;
    public object Page { get; } = page;

    [ObservableProperty] private string? _badge;
    [ObservableProperty] private bool _isSelected;
}

public sealed partial class MainViewModel : ObservableObject
{
    private readonly DispatcherTimer _toastTimer = new() { Interval = TimeSpan.FromSeconds(2.4) };

    public MainViewModel(AppServices services)
    {
        Services = services;
        Modules = [.. new[] { 3, 4, 5, 6 }.Select(n => new ModuleViewModel(n, services, ShowToast))];
        Favorites = new FavoritesViewModel(services, ShowToast);
        Investigations = new InvestigationsViewModel(services, ShowToast);
        Settings = new SettingsViewModel(services, ShowToast, ClearData);

        foreach (var m in Modules)
        {
            var item = new NavItem(m.Title, m.Length.ToString(), m);
            m.StatsChanged += () => item.Badge = m.FreeCount > 0 ? Format.Compact(m.FreeCount) : null;
            item.Badge = m.FreeCount > 0 ? Format.Compact(m.FreeCount) : null;
            ModuleItems.Add(item);
        }
        InvestigationsItem = new NavItem("Investigações", "", Investigations);
        FavoritesItem = new NavItem("Favoritos", "★", Favorites);
        SettingsItem = new NavItem("Configurações", "⚙", Settings);

        foreach (var item in ModuleItems.Append(InvestigationsItem).Append(FavoritesItem).Append(SettingsItem))
        {
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(NavItem.IsSelected) && item.IsSelected) Selected = item;
            };
        }
        _selected = ModuleItems[0];
        ModuleItems[0].IsSelected = true;
        _toastTimer.Tick += (_, _) => { IsToastVisible = false; _toastTimer.Stop(); };
    }

    public AppServices Services { get; }
    public AccountService Account => Services.Account;
    public IReadOnlyList<ModuleViewModel> Modules { get; }
    public FavoritesViewModel Favorites { get; }
    public InvestigationsViewModel Investigations { get; }
    public NavItem InvestigationsItem { get; }
    public SettingsViewModel Settings { get; }

    public ObservableCollection<NavItem> ModuleItems { get; } = [];
    public NavItem FavoritesItem { get; }
    public NavItem SettingsItem { get; }

    [ObservableProperty] private NavItem _selected;
    [ObservableProperty] private string _toastText = "";
    [ObservableProperty] private bool _isToastVisible;

    public object CurrentPage => Selected.Page;

    partial void OnSelectedChanged(NavItem value)
    {
        value.IsSelected = true;
        OnPropertyChanged(nameof(CurrentPage));
        if (value.Page is FavoritesViewModel f) f.Reload();
    }

    public void Navigate(NavItem item) => Selected = item;

    public void ShowToast(string text)
    {
        ToastText = text;
        IsToastVisible = true;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private async void ClearData()
    {
        foreach (var m in Modules) await m.StopForExitAsync();
        Services.Database.ClearCache();
        foreach (var m in Modules)
        {
            m.ResetAfterClear();
        }
        Favorites.Reload();
        ShowToast("Histórico apagado");
    }

    public bool AnyRunning => Modules.Any(m => m.IsRunning) || Investigations.IsRunning;

    public async Task ShutdownAsync()
    {
        await Task.WhenAll(Modules.Select(m => m.StopForExitAsync()).Append(Investigations.StopAsync()));
    }
}
