namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// Which page a window opens on when it starts. The last tab is saved with the tab layout it was saved under
/// (<c>UiState.TabLayout</c>), so a number from a layout that numbered the tabs differently is never read as a page.
/// </summary>
public static class TabLayouts
{
    /// <summary>
    /// The oldest layout whose tab numbers still name the pages they name today. Layout 5 (3.9.3) had fifteen tabs, numbered 0 to
    /// 14; layout 6 (3.10.0) appends the Learn hub as 15 and renumbers nothing, because the rail's order is a separate list. A
    /// layout older than 5 put other pages at those numbers (8 was Watchlist before the LEARN pages), so it is not read.
    /// </summary>
    public const int SameNumbersFrom = 5;

    /// <summary>
    /// The tab number a saved position means in the current layout, or null when the saved layout is older than
    /// <see cref="SameNumbersFrom"/> or newer than this build knows (a state file from a later release).
    /// </summary>
    public static int? Migrate(int savedLayout, int savedIndex, int currentLayout)
        => savedLayout >= SameNumbersFrom && savedLayout <= currentLayout ? savedIndex : null;

    /// <summary>The tab to open: the migrated position kept inside the tabs that exist, or <paramref name="fallbackIndex"/> (the Dashboard).</summary>
    public static int Restore(int savedLayout, int savedIndex, int currentLayout, int tabCount, int fallbackIndex)
        => Migrate(savedLayout, savedIndex, currentLayout) is { } index ? Math.Clamp(index, 0, tabCount - 1) : fallbackIndex;
}
