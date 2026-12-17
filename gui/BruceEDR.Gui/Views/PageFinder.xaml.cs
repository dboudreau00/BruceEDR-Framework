using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

public partial class PageFinder : Window
{
    /// <summary>
    /// One line of the list. A tab has its <see cref="Page"/> and its shortcut. Something that is not a tab (a Learn lesson or
    /// incident) has no Page: its <see cref="Target"/> says where it goes and its Shortcut line holds what kind of thing it is.
    /// </summary>
    private sealed record Entry(TabItem? Page, string Title, string Icon, string Shortcut, string Target = "");
    private readonly Entry[] _pages;
    private readonly IInputElement? _returnFocusTo;

    /// <summary>The tab the person chose; null for Esc, and for a chosen line that is not a tab (then <see cref="Target"/> is set).</summary>
    public TabItem? Destination => (Results.SelectedItem as Entry)?.Page;

    /// <summary>Where a chosen line that is not a tab goes ("" for a tab or for nothing chosen).</summary>
    public string Target => (Results.SelectedItem as Entry)?.Target ?? "";

    public PageFinder(TabControl pages, IEnumerable<LearnFinderEntry>? learn = null)
    {
        // Esc gives the focus back to what had it, so a keyboard user is not dropped at the top of the window.
        _returnFocusTo = Keyboard.FocusedElement;
        // In the order the rail shows them, not the order of the tabs, so the list reads like the rail. Only the tabs that can be
        // opened now: a disabled or hidden tab is not offered.
        _pages = Nav.InRailOrder(pages)
            .Where(p => p.IsEnabled && p.Visibility == Visibility.Visible)
            .Select(p => new Entry(p, p.Header.ToString() ?? "", Nav.GetIcon(p), p.ToolTip?.ToString() ?? ""))
            // The Learn modules, lessons, rule challenges and incidents, after the tabs (the Learn tab itself is already in the list).
            .Concat((learn ?? Array.Empty<LearnFinderEntry>()).Where(l => l.Kind != "Page").Select(l => new Entry(null, l.Title, LearnIcon(l.Kind), l.Kind, l.Target)))
            .ToArray();
        InitializeComponent();
        TitleBar.UseAppColours(this);
        RefreshResults();
        // Keys typed straight after Ctrl+K wait for this window and reach it as soon as it is active, which can be before Loaded
        // (issue 105: with very fast typing, letters and the Enter were lost once). The box is the window's focused element from
        // the start (the XAML), and takes the focus again whenever the window becomes active.
        Activated += (_, _) => FocusQuery();
        Loaded += (_, _) => FocusQuery();
        Closed += (_, _) => RestoreFocus();
    }

    private static string LearnIcon(string kind) => kind switch { "Lesson" => "\uE8A5", "Rule challenge" => "\uE70F", "Incident" => "\uE768", _ => "\uE7BC" };

    /// <summary>After Esc (or the close box) the focus goes back to where it was. A chosen page is focused by the window itself.</summary>
    private void RestoreFocus()
    {
        if (DialogResult == true || _returnFocusTo is not UIElement { IsVisible: true } element) return;
        element.Dispatcher.BeginInvoke(() => element.Focus(), System.Windows.Threading.DispatcherPriority.Input);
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
                if (Results.SelectedItem is Entry) DialogResult = true;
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
