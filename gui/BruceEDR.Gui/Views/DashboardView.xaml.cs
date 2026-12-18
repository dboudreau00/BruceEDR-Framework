using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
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
