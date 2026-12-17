using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using BruceEDR.Gui.Services;

namespace BruceEDR.Gui.Views;

public partial class PageFinder : Window
{
    private sealed record Entry(TabItem Page, string Title, string Icon, string Shortcut);
    private readonly Entry[] _pages;
    public TabItem? Destination => (Results.SelectedItem as Entry)?.Page;

    public PageFinder(TabControl pages)
    {
        // In the order the rail shows them, not the order of the tabs, so the list reads like the rail.
        _pages = Nav.InRailOrder(pages)
            .Where(p => p.IsEnabled && p.Visibility == Visibility.Visible)
            .Select(p => new Entry(p, p.Header.ToString() ?? "", Nav.GetIcon(p), p.ToolTip?.ToString() ?? ""))
            .ToArray();
        InitializeComponent();
        TitleBar.UseAppColours(this);
        RefreshResults();
        // Keys typed straight after Ctrl+K wait for this window and reach it as soon as it is active, which can be before Loaded
        // (issue 105: with very fast typing, letters and the Enter were lost once). The box is the window's focused element from
        // the start (the XAML), and takes the focus again whenever the window becomes active.
        Activated += (_, _) => FocusQuery();
        Loaded += (_, _) => FocusQuery();
    }

    private void FocusQuery()
    {
        if (!Query.IsKeyboardFocused) Query.Focus();
    }

    private static bool Matches(Entry page, string query) => page.Title.Contains(query.Trim(), StringComparison.OrdinalIgnoreCase);

    private void Filter(object sender, TextChangedEventArgs e) => RefreshResults();

    private void RefreshResults()
    {
        var query = Query.Text;
        Results.ItemsSource = _pages.Where(p => Matches(p, query)).ToArray();
        Select(0);
    }

    private void Select(int index)
    {
        if (!Results.HasItems) return;
        Results.SelectedIndex = Math.Clamp(index, 0, Results.Items.Count - 1);
        Results.ScrollIntoView(Results.SelectedItem);
    }

    /// <summary>Typing anywhere in the window (the list after a click, the window itself) types into the box.</summary>
    private void OnText(object sender, TextCompositionEventArgs e)
    {
        if (Query.IsKeyboardFocusWithin || string.IsNullOrEmpty(e.Text) || char.IsControl(e.Text[0])) return;
        Query.Focus();
        Query.AppendText(e.Text);
        Query.CaretIndex = Query.Text.Length;
        e.Handled = true;
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Escape: DialogResult = false; break;
            case Key.Enter:
                // Enter opens what the box says now: a list that has not caught up with the box is filtered again first.
                if (Results.SelectedItem is not Entry chosen || !Matches(chosen, Query.Text)) RefreshResults();
                if (Destination != null) DialogResult = true;
                break;
            case Key.Down when Query.IsKeyboardFocused: Select(Results.SelectedIndex + 1); break;
            case Key.Up when Query.IsKeyboardFocused: Select(Results.SelectedIndex - 1); break;
            default: return;
        }
        e.Handled = true;
    }

    private void OpenPage(object sender, MouseButtonEventArgs e)
    {
        if (sender is ListBoxItem { IsSelected: true }) DialogResult = true;
    }
}
