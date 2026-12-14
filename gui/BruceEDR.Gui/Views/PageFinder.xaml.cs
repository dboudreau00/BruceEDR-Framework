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
        _pages = pages.Items.OfType<TabItem>()
            .Where(p => p.IsEnabled && p.Visibility == Visibility.Visible)
            .Select(p => new Entry(p, p.Header.ToString() ?? "", Nav.GetIcon(p), p.ToolTip?.ToString() ?? ""))
            .ToArray();
        InitializeComponent();
        TitleBar.UseAppColours(this);
        RefreshResults();
        Loaded += (_, _) => Query.Focus();
    }

    private void Filter(object sender, TextChangedEventArgs e) => RefreshResults();

    private void RefreshResults()
    {
        var query = Query.Text.Trim();
        Results.ItemsSource = _pages.Where(p => p.Title.Contains(query, StringComparison.OrdinalIgnoreCase)).ToArray();
        Select(0);
    }

    private void Select(int index)
    {
        if (!Results.HasItems) return;
        Results.SelectedIndex = Math.Clamp(index, 0, Results.Items.Count - 1);
        Results.ScrollIntoView(Results.SelectedItem);
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Escape: DialogResult = false; break;
            case Key.Enter:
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
