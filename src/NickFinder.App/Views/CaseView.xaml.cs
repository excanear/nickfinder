using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace NickFinder.App.Views;

public partial class CaseView : UserControl
{
    public CaseView() => InitializeComponent();

    private void Menu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { ContextMenu: { } menu } button)
        {
            menu.DataContext = button.DataContext;
            menu.PlacementTarget = button;
            menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            menu.IsOpen = true;
        }
    }

    // ---------- Zoom e arrasto do grafo ----------

    private Point? _dragStart;
    private Point _panStart;

    private void Graph_MouseWheel(object sender, MouseWheelEventArgs e)
    {
        var factor = e.Delta > 0 ? 1.15 : 1 / 1.15;
        var scale = Math.Clamp(GraphScale.ScaleX * factor, 0.5, 6);
        GraphScale.ScaleX = GraphScale.ScaleY = scale;
        e.Handled = true;
    }

    private void Graph_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount > 1) return;
        _dragStart = e.GetPosition(GraphFrame);
        _panStart = new Point(GraphPan.X, GraphPan.Y);
        GraphFrame.CaptureMouse();
    }

    private void Graph_MouseMove(object sender, MouseEventArgs e)
    {
        if (_dragStart is not { } start || e.LeftButton != MouseButtonState.Pressed) return;
        var now = e.GetPosition(GraphFrame);
        GraphPan.X = _panStart.X + (now.X - start.X);
        GraphPan.Y = _panStart.Y + (now.Y - start.Y);
    }

    private void Graph_MouseUp(object sender, MouseButtonEventArgs e)
    {
        _dragStart = null;
        GraphFrame.ReleaseMouseCapture();
    }

    private void GraphReset_Click(object sender, RoutedEventArgs e)
    {
        GraphScale.ScaleX = GraphScale.ScaleY = 1;
        GraphPan.X = GraphPan.Y = 0;
    }
}
