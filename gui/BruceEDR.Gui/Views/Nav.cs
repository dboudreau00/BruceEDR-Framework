using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Views;

/// <summary>Sidebar item decorations read by the Nav.Item template.</summary>
public static class Nav
{
    public static readonly System.Windows.Input.RoutedCommand FindPage = new();

    // The sidebar scrolls when the window is short, so a tab chosen by Ctrl+number or from another screen
    // must bring itself into view, or the selection would sit out of sight. It is done after the layout that follows the choice
    // (a choice made while the window is still being built, or while the banner above changes the rail's height, is measured
    // late), and KeepSelectedInView repeats it whenever the list is resized.
    static Nav()
    {
        EventManager.RegisterClassHandler(typeof(TabItem), System.Windows.Controls.Primitives.Selector.SelectedEvent,
            new RoutedEventHandler((sender, _) =>
            {
                if (sender is not TabItem tab) return;
                tab.BringIntoView();
                tab.Dispatcher.BeginInvoke(() => { if (tab.IsSelected) tab.BringIntoView(); }, System.Windows.Threading.DispatcherPriority.Loaded);
            }));
    }

    /// <summary>
    /// On the rail's ScrollViewer: whenever it is shown or resized, the selected item is brought back into view, so a window that
    /// gets shorter (a banner appears, the window is resized, the scaling changes) never leaves the chosen page under the search
    /// box or the machine card.
    /// </summary>
    public static readonly DependencyProperty KeepSelectedInViewProperty = DependencyProperty.RegisterAttached(
        "KeepSelectedInView", typeof(bool), typeof(Nav), new PropertyMetadata(false, OnKeepSelectedInViewChanged));
    public static bool GetKeepSelectedInView(DependencyObject o) => (bool)o.GetValue(KeepSelectedInViewProperty);
    public static void SetKeepSelectedInView(DependencyObject o, bool v) => o.SetValue(KeepSelectedInViewProperty, v);

    private static void OnKeepSelectedInViewChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ScrollViewer viewer) return;
        viewer.Loaded -= OnRailMeasured;
        viewer.SizeChanged -= OnRailMeasured;
        viewer.ScrollChanged -= OnRailScrolled;
        if (e.NewValue is true)
        {
            viewer.Loaded += OnRailMeasured;
            viewer.SizeChanged += OnRailMeasured;
            viewer.ScrollChanged += OnRailScrolled;
        }
    }

    /// <summary>True while more of the rail is hidden above the viewport (the top fade and divider show).</summary>
    public static readonly DependencyProperty MoreAboveProperty = DependencyProperty.RegisterAttached(
        "MoreAbove", typeof(bool), typeof(Nav), new PropertyMetadata(false));
    public static bool GetMoreAbove(DependencyObject o) => (bool)o.GetValue(MoreAboveProperty);
    public static void SetMoreAbove(DependencyObject o, bool v) => o.SetValue(MoreAboveProperty, v);

    /// <summary>True while more of the rail is hidden below the viewport (the bottom fade and divider show).</summary>
    public static readonly DependencyProperty MoreBelowProperty = DependencyProperty.RegisterAttached(
        "MoreBelow", typeof(bool), typeof(Nav), new PropertyMetadata(false));
    public static bool GetMoreBelow(DependencyObject o) => (bool)o.GetValue(MoreBelowProperty);
    public static void SetMoreBelow(DependencyObject o, bool v) => o.SetValue(MoreBelowProperty, v);

    private static void OnRailScrolled(object sender, ScrollChangedEventArgs e)
    {
        if (sender is not ScrollViewer viewer) return;
        SetMoreAbove(viewer, viewer.VerticalOffset > 0.5);
        SetMoreBelow(viewer, viewer.VerticalOffset < viewer.ScrollableHeight - 0.5);
    }

    private static void OnRailMeasured(object sender, RoutedEventArgs e)
    {
        if (sender is not ScrollViewer viewer) return;
        viewer.Dispatcher.BeginInvoke(() => SelectedItemOf(viewer)?.BringIntoView(), System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private static TabItem? SelectedItemOf(ScrollViewer viewer)
        => viewer.Content is Panel panel ? panel.Children.OfType<TabItem>().FirstOrDefault(t => t.IsSelected) : null;

    public static readonly DependencyProperty IconProperty = DependencyProperty.RegisterAttached(
        "Icon", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetIcon(DependencyObject o) => (string)o.GetValue(IconProperty);
    public static void SetIcon(DependencyObject o, string v) => o.SetValue(IconProperty, v);

    /// <summary>Count shown on the right of the item; hidden when empty or zero.</summary>
    public static readonly DependencyProperty BadgeProperty = DependencyProperty.RegisterAttached(
        "Badge", typeof(int), typeof(Nav), new PropertyMetadata(0));
    public static int GetBadge(DependencyObject o) => (int)o.GetValue(BadgeProperty);
    public static void SetBadge(DependencyObject o, int v) => o.SetValue(BadgeProperty, v);

    /// <summary>True for the items that carry a number badge (<see cref="RailCounts.ShowsNumber"/>); any other item with a count shows a dot.</summary>
    public static readonly DependencyProperty NumberedProperty = DependencyProperty.RegisterAttached(
        "Numbered", typeof(bool), typeof(Nav), new PropertyMetadata(false));
    public static bool GetNumbered(DependencyObject o) => (bool)o.GetValue(NumberedProperty);
    public static void SetNumbered(DependencyObject o, bool v) => o.SetValue(NumberedProperty, v);

    /// <summary>Short accent label beside the item (e.g. "AI"); hidden when empty.</summary>
    public static readonly DependencyProperty FlagProperty = DependencyProperty.RegisterAttached(
        "Flag", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetFlag(DependencyObject o) => (string)o.GetValue(FlagProperty);
    public static void SetFlag(DependencyObject o, string v) => o.SetValue(FlagProperty, v);

    /// <summary>Where the item sits in the rail, from 0 (RailLayout). The TabItems keep their positions in the window; the rail
    /// panel stacks them by this number. An item with no number goes after those that have one.</summary>
    public static readonly DependencyProperty OrderProperty = DependencyProperty.RegisterAttached(
        "Order", typeof(int), typeof(Nav), new PropertyMetadata(int.MaxValue));
    public static int GetOrder(DependencyObject o) => (int)o.GetValue(OrderProperty);
    public static void SetOrder(DependencyObject o, int v) => o.SetValue(OrderProperty, v);

    /// <summary>The group the item belongs to ("Monitor"), for the breadcrumb in the page header.</summary>
    public static readonly DependencyProperty GroupProperty = DependencyProperty.RegisterAttached(
        "Group", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetGroup(DependencyObject o) => (string)o.GetValue(GroupProperty);
    public static void SetGroup(DependencyObject o, string v) => o.SetValue(GroupProperty, v);

    /// <summary>
    /// Gives every TabItem of the window its place in the rail: its order, its group, the heading on the first item of a group,
    /// and its position in the group for a screen reader. The list is <see cref="RailLayout"/>; the tab numbers do not move.
    /// </summary>
    public static void ApplyRail(TabControl pages)
    {
        for (int i = 0; i < pages.Items.Count; i++)
        {
            if (pages.Items[i] is not TabItem tab || RailLayout.Find(i) is not { } entry) continue;
            var group = RailLayout.Members(entry.Group);
            SetOrder(tab, RailLayout.Position(i));
            SetGroup(tab, entry.Group);
            SetNumbered(tab, RailCounts.ShowsNumber(entry.Title));
            SetCrumb(tab, RailLayout.Crumb(entry.Group, entry.Title));
            SetSection(tab, RailLayout.StartsGroup(i) ? RailLayout.Heading(entry.Group) : "");
            AutomationProperties.SetPositionInSet(tab, group.ToList().FindIndex(m => m.TabIndex == i) + 1);
            AutomationProperties.SetSizeOfSet(tab, group.Count);
            AutomationProperties.SetHelpText(tab, entry.Group + " group");
        }
    }

    /// <summary>The window's TabItems in the order the rail shows them (what Find a page lists).</summary>
    public static IEnumerable<TabItem> InRailOrder(TabControl pages)
        => pages.Items.OfType<TabItem>().Select((tab, index) => (tab, index)).OrderBy(p => GetOrder(p.tab)).ThenBy(p => p.index).Select(p => p.tab);

    /// <summary>The page's part of the header breadcrumb: its title, or "" when the group's name already says it (RailLayout.Crumb).</summary>
    public static readonly DependencyProperty CrumbProperty = DependencyProperty.RegisterAttached(
        "Crumb", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetCrumb(DependencyObject o) => (string)o.GetValue(CrumbProperty);
    public static void SetCrumb(DependencyObject o, string v) => o.SetValue(CrumbProperty, v);

    /// <summary>Small heading shown above this item: the first item of each sidebar group sets it.</summary>
    public static readonly DependencyProperty SectionProperty = DependencyProperty.RegisterAttached(
        "Section", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetSection(DependencyObject o) => (string)o.GetValue(SectionProperty);
    public static void SetSection(DependencyObject o, string v) => o.SetValue(SectionProperty, v);

    /// <summary>
    /// True while the window is narrower than the compact threshold (1080 DIP): the rail shrinks to an icon column and a page
    /// may narrow its inspector. Set on the window, inherited by everything inside it, so a trigger on
    /// <c>v:Nav.Compact</c> works in any template or style.
    /// </summary>
    public static readonly DependencyProperty CompactProperty = DependencyProperty.RegisterAttached(
        "Compact", typeof(bool), typeof(Nav), new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.Inherits));
    public static bool GetCompact(DependencyObject o) => (bool)o.GetValue(CompactProperty);
    public static void SetCompact(DependencyObject o, bool v) => o.SetValue(CompactProperty, v);

    /// <summary>threat | watch | neutral: the badge colour.</summary>
    public static readonly DependencyProperty BadgeLevelProperty = DependencyProperty.RegisterAttached(
        "BadgeLevel", typeof(string), typeof(Nav), new PropertyMetadata("neutral"));
    public static string GetBadgeLevel(DependencyObject o) => (string)o.GetValue(BadgeLevelProperty);
    public static void SetBadgeLevel(DependencyObject o, string v) => o.SetValue(BadgeLevelProperty, v);
}

/// <summary>
/// Puts a thin space between the letters of a word, for the rail's group labels: the reference letter-spaces its small capitals
/// and WPF has no letter spacing. A single space between words is kept as it is.
/// </summary>
public sealed class LetterSpacedConverter : System.Windows.Data.IValueConverter
{
    private const char Thin = '\u2009';

    public object Convert(object? value, Type targetType, object? parameter, System.Globalization.CultureInfo culture)
    {
        string text = value as string ?? "";
        var spaced = new System.Text.StringBuilder(text.Length * 2);
        for (int i = 0; i < text.Length; i++)
        {
            spaced.Append(text[i]);
            if (i < text.Length - 1 && text[i] != ' ' && text[i + 1] != ' ') spaced.Append(Thin);
        }
        return spaced.ToString();
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, System.Globalization.CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>
/// The item's name and tooltip: its title, with its count and what it counts when it has one ("Process map, flagged processes: 3"), and for
/// a tooltip the shortcut after it. Values: title, count, the shortcut. What each item counts is RailCounts.Noun.
/// </summary>
public sealed class RailNameConverter : System.Windows.Data.IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, System.Globalization.CultureInfo culture)
    {
        string title = values.Length > 0 ? values[0] as string ?? "" : "";
        int count = values.Length > 1 && values[1] is int n ? n : 0;
        string name = RailCounts.Describe(title, count);
        string key = values.Length > 2 ? values[2] as string ?? "" : "";
        return key.Length > 0 ? name + "  (" + key + ")" : name;
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, System.Globalization.CultureInfo culture)
        => throw new NotSupportedException();
}
