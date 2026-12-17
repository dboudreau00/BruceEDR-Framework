namespace BruceEDR.Gui.ViewModels;

// Everything under ViewModels/Shell is free of WPF types, like ViewModels/Status and for the same reason: the test project does
// not reference the WPF app (see BruceEDR.Tests.csproj), so it compiles these files itself. What the rail shows, in which
// order and under which heading, and which saved tab a window opens on, is decided here where a test can run it.

/// <summary>One line of the rail: the page it opens (by its tab identity), the title it shows, and the group it sits in.</summary>
public sealed record RailEntry(string Group, string Title, int TabIndex);

/// <summary>
/// The rail's ordered list. The TabItems in MainWindow.xaml keep their positions (a saved tab, a shortcut and a badge all name a
/// tab by that number), so the order the learner sees and the headings come from this list instead: <c>Nav.ApplyRail</c> puts each
/// entry's position and group on its TabItem when the window opens.
/// </summary>
public static class RailLayout
{
    /// <summary>Width of the rail in DIP, brand to bottom card. Palette.xaml carries the same number as <c>Layout.Rail</c>.</summary>
    public const double FullWidth = 219;

    /// <summary>Width of the icon column the rail becomes in compact mode (<c>Layout.RailCompact</c>).</summary>
    public const double CompactWidth = 68;

    /// <summary>Compact mode starts below this window width in DIP (<c>Layout.CompactBelow</c>).</summary>
    public const double CompactBelow = 1080;

    /// <summary>Height of the page header in DIP (<c>Layout.Header</c>).</summary>
    public const double HeaderHeight = 59;

    public static readonly IReadOnlyList<string> Groups = new[] { "Monitor", "Investigate", "Network", "Learn", "Configure" };

    /// <summary>Top to bottom as the rail shows them. Every TabItem of the window appears here exactly once.</summary>
    public static readonly IReadOnlyList<RailEntry> Entries = new[]
    {
        new RailEntry("Monitor", "Dashboard", 3),
        new RailEntry("Monitor", "Live events", 4),
        new RailEntry("Monitor", "Insights", 5),

        new RailEntry("Investigate", "Incident triage", 0),
        new RailEntry("Investigate", "Process map", 1),
        new RailEntry("Investigate", "File map", 2),

        new RailEntry("Network", "API surface", 6),
        new RailEntry("Network", "Network map", 7),

        new RailEntry("Learn", "Learn", 15),
        new RailEntry("Learn", "Detection lab", 8),
        new RailEntry("Learn", "Exercises", 9),

        new RailEntry("Configure", "Watchlist", 10),
        new RailEntry("Configure", "Scout", 11),
        new RailEntry("Configure", "Coverage", 12),
        new RailEntry("Configure", "Integrations", 13),
        new RailEntry("Configure", "Settings", 14),
    };

    /// <summary>True when a window this wide (DIP) shows the rail as an icon column.</summary>
    public static bool IsCompact(double windowWidth) => windowWidth > 0 && windowWidth < CompactBelow;

    public static RailEntry? Find(int tabIndex) => Entries.FirstOrDefault(e => e.TabIndex == tabIndex);

    /// <summary>Where the tab sits in the rail, from 0; a tab that is not in the list goes after all that are.</summary>
    public static int Position(int tabIndex)
    {
        for (int i = 0; i < Entries.Count; i++)
            if (Entries[i].TabIndex == tabIndex) return i;
        return int.MaxValue;
    }

    /// <summary>The entries of one group, in rail order.</summary>
    public static IReadOnlyList<RailEntry> Members(string group) => Entries.Where(e => e.Group == group).ToArray();

    /// <summary>True for the first line of each group, where the group's heading is drawn.</summary>
    public static bool StartsGroup(int tabIndex)
    {
        int at = Position(tabIndex);
        return at < Entries.Count && (at == 0 || Entries[at - 1].Group != Entries[at].Group);
    }

    /// <summary>
    /// The second part of the header's breadcrumb ("Monitor > Dashboard"): the page's title, or "" when it would only repeat the group
    /// ("Learn > Learn", a page that is its group's only entry or carries the group's name), so the header names the place once.
    /// </summary>
    public static string Crumb(string group, string title)
        => string.Equals(group.Trim(), title.Trim(), StringComparison.OrdinalIgnoreCase) || Members(group).Count <= 1 && Members(group).All(m => m.Title == title)
            ? "" : title;

    /// <summary>The heading drawn above a group: its name in capitals.</summary>
    public static string Heading(string group) => group.ToUpperInvariant();
}
