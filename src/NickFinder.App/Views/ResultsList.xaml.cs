using System.Windows;
using System.Windows.Controls;

namespace NickFinder.App.Views;

public partial class ResultsList : UserControl
{
    public ResultsList() => InitializeComponent();

    /// <summary>Filtro escondido quando a lista é fixa (ex.: favoritos).</summary>
    public bool ShowFilter
    {
        get => FilterBox.Visibility == Visibility.Visible;
        set => FilterBox.Visibility = value ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Texto mostrado quando a tabela está vazia.</summary>
    public string EmptyMessage
    {
        get => EmptyHint.Text;
        set => EmptyHint.Text = value;
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { ContextMenu: { } menu } button)
        {
            menu.DataContext = button.DataContext;
            menu.PlacementTarget = button;
            menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            menu.IsOpen = true;
        }
    }
}
