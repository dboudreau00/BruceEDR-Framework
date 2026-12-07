using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace BruceEDR.Gui.Views;

public partial class DashboardView : UserControl
{
    public DashboardView() => InitializeComponent();

    /// <summary>A row chosen from another screen (a Live events row, the tray balloon) may be below the visible part of the list.</summary>
    private void Threats_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: { } item } grid) grid.ScrollIntoView(item);
    }

    /// <summary>The "more" button opens its own menu below it (a button does not open a context menu by itself).</summary>
    private void MoreButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { ContextMenu: { } menu } button) return;
        menu.PlacementTarget = button;
        menu.Placement = PlacementMode.Bottom;
        menu.IsOpen = true;
    }
}
