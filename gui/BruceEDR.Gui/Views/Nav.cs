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
    // must bring itself into view, or the selection would sit out of sight.
    static Nav()
    {
        EventManager.RegisterClassHandler(typeof(TabItem), System.Windows.Controls.Primitives.Selector.SelectedEvent,
            new RoutedEventHandler((sender, _) => (sender as TabItem)?.BringIntoView()));
    }

    public static readonly DependencyProperty IconProperty = DependencyProperty.RegisterAttached(
        "Icon", typeof(string), typeof(Nav), new PropertyMetadata(""));
    public static string GetIcon(DependencyObject o) => (string)o.GetValue(IconProperty);
    public static void SetIcon(DependencyObject o, string v) => o.SetValue(IconProperty, v);

    /// <summary>Count shown on the right of the item; hidden when empty or zero.</summary>
    public static readonly DependencyProperty BadgeProperty = DependencyProperty.RegisterAttached(
        "Badge", typeof(int), typeof(Nav), new PropertyMetadata(0));
    public static int GetBadge(DependencyObject o) => (int)o.GetValue(BadgeProperty);
    public static void SetBadge(DependencyObject o, int v) => o.SetValue(BadgeProperty, v);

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
            SetSection(tab, RailLayout.StartsGroup(i) ? RailLayout.Heading(entry.Group) : "");
            AutomationProperties.SetPositionInSet(tab, group.ToList().FindIndex(m => m.TabIndex == i) + 1);
            AutomationProperties.SetSizeOfSet(tab, group.Count);
            AutomationProperties.SetHelpText(tab, entry.Group + " group");
        }
    }

    /// <summary>The window's TabItems in the order the rail shows them (what Find a page lists).</summary>
    public static IEnumerable<TabItem> InRailOrder(TabControl pages)
        => pages.Items.OfType<TabItem>().Select((tab, index) => (tab, index)).OrderBy(p => GetOrder(p.tab)).ThenBy(p => p.index).Select(p => p.tab);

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
