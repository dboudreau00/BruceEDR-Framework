using System.Windows;
using System.Windows.Controls;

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
