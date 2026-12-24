using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>
/// "Find a page" (Ctrl+K): the pages and the Learn lines in a card over the dimmed window (<see cref="DialogHost"/>). Esc closes it and
/// the focus goes back to where it was (the host does that); Enter opens the line the words in the box pick at that moment, or, with the
/// focus in the list, the line chosen there.
/// </summary>
public partial class PageFinder : UserControl
{
    /// <summary>
    /// One line of the list. A tab has its <see cref="Page"/> and its shortcut. Something that is not a tab (a Learn lesson or
    /// incident) has no Page: its <see cref="Target"/> says where it goes and its Shortcut line holds what kind of thing it is.
    /// </summary>
    private sealed record Entry(TabItem? Page, string Title, string Icon, string Shortcut, string Target = "");
    private readonly Entry[] _pages;
    private bool _chosenByHand;   // the person moved to a line with the arrow keys (the filter's own highlight is not a choice)
    private bool _opening;        // Enter was pressed and the line is being resolved

    /// <summary>The tab the person chose; null for Esc, and for a chosen line that is not a tab (then <see cref="Target"/> is set).</summary>
    public TabItem? Destination => (Results.SelectedItem as Entry)?.Page;

    /// <summary>Where a chosen line that is not a tab goes ("" for a tab or for nothing chosen).</summary>
    public string Target => (Results.SelectedItem as Entry)?.Target ?? "";

    /// <summary>What takes the keyboard focus when the card opens.</summary>
    public FrameworkElement InitialFocus => Query;

    public PageFinder(TabControl pages, IEnumerable<LearnFinderEntry>? learn = null)
    {
        // In the order the rail shows them, not the order of the tabs, so the list reads like the rail. Only the tabs that can be
        // opened now: a disabled or hidden tab is not offered.
        _pages = Nav.InRailOrder(pages)
            .Where(p => p.IsEnabled && p.Visibility == Visibility.Visible)
            .Select(p => new Entry(p, p.Header.ToString() ?? "", Nav.GetIcon(p), p.ToolTip?.ToString() ?? ""))
            // The Learn modules, lessons, rule challenges and incidents, after the tabs (the Learn tab itself is already in the list).
            .Concat((learn ?? Array.Empty<LearnFinderEntry>()).Where(l => l.Kind != "Page").Select(l => new Entry(null, l.Title, LearnIcon(l.Kind), l.Kind, l.Target)))
            .ToArray();
        InitializeComponent();
        RefreshResults();
    }

    private static string LearnIcon(string kind) => kind switch { "Lesson" => "", "Rule challenge" => "", "Incident" => "", _ => "" };

    private void Done(bool chosen) => DialogHost.Close(this, chosen);

    private void Filter(object sender, TextChangedEventArgs e)
    {
        _chosenByHand = false;
        RefreshResults();
    }

    private void RefreshResults()
    {
        var query = Query.Text;
        var titles = _pages.Select(p => p.Title).ToArray();
        Results.ItemsSource = FinderChoice.Filter(titles, query).Select(i => _pages[i]).ToArray();   // one rule for the list and for Enter
        Select(0);
    }

    private void Select(int index)
    {
        if (!Results.HasItems) return;
        Results.SelectedIndex = Math.Clamp(index, 0, Results.Items.Count - 1);
        Results.ScrollIntoView(Results.SelectedItem);
    }

    /// <summary>Typing anywhere in the card (the list after a click, the card itself) types into the box.</summary>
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
            case Key.Escape: Done(false); break;
            case Key.Enter when Keyboard.FocusedElement is ButtonBase: return;   // Close closes; it must not open a page
            case Key.Enter:
                // In the list the highlighted line is the one the person went to, with whatever keys.
                if (Results.IsKeyboardFocusWithin) _chosenByHand = true;
                OpenWhatTheBoxSays();
                break;
            case Key.Down when Query.IsKeyboardFocused: _chosenByHand = true; Select(Results.SelectedIndex + 1); break;
            case Key.Up when Query.IsKeyboardFocused: _chosenByHand = true; Select(Results.SelectedIndex - 1); break;
            default: return;
        }
        e.Handled = true;
    }

    /// <summary>
    /// Enter opens the line the box text selects at the moment it is acted on, not the line the list happens to highlight. Keys typed
    /// quickly (a person who types "settings" and Enter at once) can reach the Enter before the last letters have been through the
    /// box and before the filter has run again; the list then still shows an earlier answer, and opening its highlight opened the
    /// wrong page. So the work waits behind the input already queued, then reads the box (<see cref="FinderChoice.Pick"/>), puts the
    /// list on that line and only then answers.
    /// </summary>
    private void OpenWhatTheBoxSays()
    {
        if (_opening) return;
        _opening = true;
        Dispatcher.BeginInvoke(() =>
        {
            _opening = false;
            var titles = _pages.Select(p => p.Title).ToArray();
            var shown = Results.Items.OfType<Entry>().ToList();
            int highlighted = Results.SelectedItem is Entry now ? Array.IndexOf(_pages, now) : -1;
            int pick = FinderChoice.Pick(titles, Query.Text, highlighted, _chosenByHand);
            if (pick < 0) return;
            if (!shown.Contains(_pages[pick])) RefreshResults();   // the list has not caught up with the box: filter again first
            Results.SelectedItem = _pages[pick];
            if (Results.SelectedItem is Entry) Done(true);
        }, System.Windows.Threading.DispatcherPriority.Background);
    }

    private void OpenPage(object sender, MouseButtonEventArgs e)
    {
        if (sender is ListBoxItem { IsSelected: true }) Done(true);
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Done(false);
}
