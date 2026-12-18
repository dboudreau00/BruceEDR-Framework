namespace BruceEDR.Gui.ViewModels;

// WPF-free, like the rest of ViewModels/Shell, so the test project compiles and runs it: the rail's row arithmetic (where a scrolled
// rail may rest), and which rail items carry a number and which a dot.

/// <summary>
/// Where the scrolling rail may rest. The rail is a stack of rows (a TabItem with the heading of its group above it, when it starts one);
/// its scroll offset is always the top of a row, so a row is never cut at the top and a heading is never sliced. The view
/// (<c>RailPanel</c>) asks these functions; nothing here knows about WPF.
/// </summary>
public static class RailSnap
{
    private const double Epsilon = 0.01;

    /// <summary>The top of each row, from the row heights in order.</summary>
    public static double[] Tops(IEnumerable<double> heights)
    {
        var tops = new List<double>();
        double y = 0;
        foreach (var h in heights) { tops.Add(y); y += Math.Max(0, h); }
        return tops.ToArray();
    }

    /// <summary>
    /// The furthest the rail may scroll: the first row top that leaves the last row's bottom in view (the rail ends on a row top, with
    /// a little empty space below the last row, rather than with a row cut at the top). 0 when everything fits.
    /// </summary>
    public static double MaxOffset(double[] tops, double extent, double viewport)
    {
        double need = extent - viewport;
        if (need <= Epsilon) return 0;
        foreach (var t in tops) if (t >= need - Epsilon) return t;
        return need;   // a viewport shorter than the last row: nothing to snap to
    }

    /// <summary>The row top nearest to <paramref name="offset"/>, within 0 and the maximum.</summary>
    public static double Snap(double offset, double[] tops, double max)
    {
        offset = Math.Min(Math.Max(offset, 0), max);
        double best = 0, distance = double.MaxValue;
        foreach (var t in tops.Where(t => t <= max + Epsilon).Append(max))
        {
            double d = Math.Abs(t - offset);
            if (d < distance) { distance = d; best = t; }
        }
        return Math.Min(best, max);
    }

    /// <summary>One row down: the next row top below the offset (the maximum when there is none).</summary>
    public static double Next(double offset, double[] tops, double max)
    {
        foreach (var t in tops) if (t > offset + Epsilon && t <= max + Epsilon) return t;
        return max;
    }

    /// <summary>One row up: the row top above the offset (0 when there is none).</summary>
    public static double Previous(double offset, double[] tops)
    {
        double best = 0;
        foreach (var t in tops) if (t < offset - Epsilon) best = t;
        return best;
    }

    /// <summary>
    /// The offset that shows a row at <paramref name="top"/>..<paramref name="bottom"/> in whole: the current offset when it is already in
    /// view, else the nearest row top that brings it in (rows above scroll to their own top, rows below to the first top that shows their
    /// bottom).
    /// </summary>
    public static double Reveal(double top, double bottom, double offset, double viewport, double[] tops, double max)
    {
        if (top >= offset - Epsilon && bottom <= offset + viewport + Epsilon) return Math.Min(offset, max);
        if (top < offset) return Math.Min(top, max);
        double wanted = bottom - viewport;
        foreach (var t in tops) if (t >= wanted - Epsilon) return Math.Min(t, max);
        return max;
    }
}

/// <summary>
/// What each rail item counts, and how it shows it. The reference has one number on the rail (Incident triage); the product has a few real
/// counts besides it. Two items carry a number (the threats in triage and the alerts not yet read in Live events); any other item with a
/// count shows a small dot, and the count, with what it counts, is in its name and tooltip.
/// </summary>
public static class RailCounts
{
    /// <summary>True for the two items that carry a number badge.</summary>
    public static bool ShowsNumber(string title) => title is "Incident triage" or "Live events";

    /// <summary>What the item's count counts ("" when the item has no count at all).</summary>
    public static string Noun(string title) => title switch
    {
        "Incident triage" => "incidents",
        "Live events" => "unread alerts",
        "Process map" => "flagged processes",
        "File map" => "melted files",
        "Dashboard" => "flagged processes",
        "API surface" => "beaconing endpoints",
        "Watchlist" => "armed entries",
        "Scout" => "armed rules",
        _ => "",
    };

    /// <summary>The item's name for a screen reader and its tooltip: the title alone, or the title with the count and what it counts.</summary>
    public static string Describe(string title, int count)
    {
        string noun = Noun(title);
        return count > 0 && noun.Length > 0 ? title + ", " + noun + ": " + count : title;
    }
}
