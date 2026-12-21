using System.Globalization;
using System.Windows.Controls;
using System.Windows.Data;

namespace NickFinder.App.Views;

public partial class ModuleView : UserControl
{
    public ModuleView() => InitializeComponent();
}

/// <summary>Inverte um bool (usado para travar os filtros durante a varredura).</summary>
public sealed class Inverse : IValueConverter
{
    public static Inverse Instance { get; } = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;
}
