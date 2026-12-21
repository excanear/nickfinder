using System.Windows.Media;
using Wpf.Ui.Appearance;

namespace NickFinder.App.Services;

/// <summary>O app usa só o tema claro, com o azul da marca como cor de destaque dos controles.</summary>
public static class ThemeService
{
    private static readonly Color Brand = Color.FromRgb(0x23, 0x46, 0xD8);

    public static void Apply()
    {
        ApplicationThemeManager.Apply(ApplicationTheme.Light, Wpf.Ui.Controls.WindowBackdropType.None, updateAccent: false);
        ApplicationAccentColorManager.Apply(Brand, ApplicationTheme.Light);
    }
}
