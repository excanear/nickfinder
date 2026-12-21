using CommunityToolkit.Mvvm.ComponentModel;
using NickFinder.Core.Mojang;
using NickFinder.Core.Storage;

namespace NickFinder.App.ViewModels;

public sealed partial class NickItemViewModel : ObservableObject
{
    public NickItemViewModel(NickRecord record)
    {
        Name = record.Name;
        _status = record.Status;
        _checkedAt = record.CheckedAt;
        _favorite = record.Favorite;
    }

    public string Name { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText), nameof(StatusKind))]
    private NameStatus _status;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CheckedText))]
    private DateTimeOffset _checkedAt;

    [ObservableProperty] private bool _favorite;
    [ObservableProperty] private bool _isChecking;

    public string StatusText => Status.ToDisplay();

    /// <summary>Usado no XAML para escolher a cor da etiqueta.</summary>
    public string StatusKind => Status switch
    {
        NameStatus.Available => "Free",
        NameStatus.ProbablyAvailable => "Maybe",
        NameStatus.Taken => "Taken",
        NameStatus.Blocked => "Blocked",
        NameStatus.Error => "Blocked",
        _ => "Pending",
    };

    public string CheckedText => CheckedAt.ToUnixTimeSeconds() == 0
        ? "nunca verificado"
        : Relative(DateTimeOffset.UtcNow - CheckedAt);

    private static string Relative(TimeSpan t) => t.TotalSeconds switch
    {
        < 60 => "agora",
        < 3600 => $"há {(int)t.TotalMinutes} min",
        < 86400 => $"há {(int)t.TotalHours} h",
        _ => $"há {(int)t.TotalDays} d",
    };
}
