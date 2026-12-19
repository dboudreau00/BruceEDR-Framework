using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

public partial class DashboardView : UserControl
{
    public DashboardView() => InitializeComponent();

    /// <summary>
    /// A row chosen from another screen (a Live events row, the tray balloon) may be below the visible part of the list, and the
    /// list may be below the visible part of the page. A row the reader just clicked is already in view, so the page stays put.
    /// </summary>
    private void Threats_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is not DataGrid { SelectedItem: { } item } grid) return;
        grid.ScrollIntoView(item);
        if (!grid.IsMouseOver && !grid.IsKeyboardFocusWithin) ShowSplitRow();
    }

    /// <summary>
    /// A right-click chooses the row under the pointer, as it does in a file list. The grid selects on the left button only, and the row
    /// menu (Allow this program, Stop one rule, Mark reviewed, the copies) is the grid's own and acts on the selected row: a right-click
    /// on a row that was not selected opened it for whichever row was selected before, and for none once the row just allowed had left the
    /// list, when every item was greyed out (the 3.11.0 lab: no usable "Allow this program..." on an older row). The event is left
    /// unhandled, so the menu still opens when the button comes up, now with the row's own items enabled.
    /// </summary>
    private void Threats_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is not DataGrid grid) return;
        var row = RowAt(e.OriginalSource as DependencyObject);
        if (row?.Item is not ThreatRow item || ReferenceEquals(grid.SelectedItem, item)) return;
        grid.SelectedItem = item;
    }

    /// <summary>The grid row a click landed in: up from what was hit, by the visual tree and, for the words in a cell (a Run is no Visual), the logical one.</summary>
    private static DataGridRow? RowAt(DependencyObject? source)
    {
        while (source is not null and not DataGridRow)
            source = source is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(source)
                : LogicalTreeHelper.GetParent(source);
        return source as DataGridRow;
    }

    /// <summary>Scrolls the page to the list and the detail once the page has been laid out (a tab that is only now opening has no layout yet).</summary>
    private void ShowSplitRow() => Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => SplitRow.BringIntoView()));

    /// <summary>The "more" button opens its own menu below it (a button does not open a context menu by itself).</summary>
    private void MoreButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { ContextMenu: { } menu } button) return;
        menu.PlacementTarget = button;
        menu.Placement = PlacementMode.Bottom;
        menu.IsOpen = true;
    }

    /// <summary>
    /// "Monitor status" on the problem notice: the monitor health list is the card beside the verdicts while no process is
    /// selected, so this clears the selection (the same thing a click in an empty part of the list would mean) and shows the card.
    /// </summary>
    private void ShowHealth_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm) vm.SelectedThreat = null;
        ShowSplitRow();
    }

    private void SplitRow_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!e.WidthChanged) return;
        double inspector = (double)FindResource(Nav.GetCompact(Inspector) ? "Layout.InspectorCompact" : "Layout.Inspector");
        bool stack = DashboardSplit.ShouldStack(e.NewSize.Width, inspector, 18);
        if (stack == (Grid.GetRow(Inspector) == 1)) return;
        Grid.SetRow(Inspector, stack ? 1 : 0);
        Grid.SetColumn(Inspector, stack ? 0 : 2);
        Grid.SetColumnSpan(Inspector, stack ? 3 : 1);
        if (stack)
        {
            Inspector.Width = double.NaN;
            Inspector.Margin = new Thickness(0, 18, 0, 0);
            SplitGap.Width = new GridLength(0);
        }
        else
        {
            Inspector.ClearValue(WidthProperty);
            Inspector.ClearValue(MarginProperty);
            SplitGap.Width = (GridLength)FindResource("Layout.GapColumn");
        }
    }

    /// <summary>The list and the detail scroll inside the page: at their end the wheel goes on to the page.</summary>
    private void Inner_PreviewMouseWheel(object sender, MouseWheelEventArgs e) => WheelForward.Handle(sender, e, PageScroll);
}
